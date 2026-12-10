//! Virtual Filesystem layer
//!
//! Provides file open/read/close/seek via a global file table.
//! Thread FD arrays index into this table. FDs 0/1/2 are reserved
//! for stdin/stdout/stderr and handled directly in syscall handlers.
//!
//! Disk volatility is composed below filesystems by the block-device RAM
//! overlay. VFS itself has no RAM-specific data path.
//!
//! All VFS state — the mount table, open-file table, and path/dir caches — is
//! a single kernel-wide singleton (`Vfs`) behind a
//! `spin::Mutex`, so access is borrow-checked and correct under multiple cores.
//! The lock is taken only from kernel/event-loop context (ISRs merely queue), so
//! a plain spinlock suffices. To stay deadlock-free, the *state* lives in `&mut
//! self` methods on `Vfs` (which call each other via `self`, never re-locking);
//! the public free functions are thin wrappers that lock once, and the
//! orchestrators (`open`/`read`/…, which only juggle the caller's fd array and
//! call other public wrappers) never hold the lock across a call. The backing
//! filesystems never call back into `vfs`, so holding the lock across `fs.read`/
//! `fs.open` is safe.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;
use crate::kernel::thread::{FdKind, MAX_FDS};
use crate::kernel::fs::grant::WriteAccess;

pub mod mapping;

/// First usable file descriptor (0=stdin, 1=stdout, 2=stderr)
const FIRST_FD: usize = 3;

/// Maximum length of a normalized path key
pub const PATH_KEY_MAX: usize = 1024;

type LayerVisitor<'a> =
    dyn FnMut(u8, &'static dyn Filesystem, &[u8]) -> bool + 'a;

/// Filesystem trait — implemented by PortableExt4Fs, FatFs, SmbFs, etc.
/// VFS resolves names by exact bytes regardless of the storage format. The
/// DOS personality owns case-folding and its short-name namespace (DFS).
///
/// This is 9P-shaped: `open(path)` is a fused Twalk+Topen returning a fid
/// (`Vnode::handle`), `read`/`write` carry the offset per call (like `Tread`/
/// `Twrite`, so a fid can be shared across independent offsets), `clunk`
/// releases a fid (`Tclunk`), and `remove` deletes a path (`Tremove`).
/// In-process servers implement it as direct calls; a future wire codec can
/// marshal the same operations over virtio-9p / TCP behind this trait.
/// Ownership and permission FACTS about an object — what the filesystem
/// records, with no judgement about what it means.
///
/// Deciding whether RetroOS may write something is policy and lives above
/// (see `kernel::fs::grant`); a filesystem only reports.
#[derive(Clone, Copy)]
pub struct Meta {
    pub uid: u32,
    pub gid: u32,
    /// POSIX mode bits.
    pub mode: u32,
}

/// Backend freshness information, not cache policy. Local files are mutated
/// through VFS; externally mutable backends report a version and current size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentVersion {
    pub revision: [u64; 3],
    pub size: Option<u32>,
}

impl ContentVersion {
    pub const LOCAL: Self = Self { revision: [0; 3], size: None };
}

/// Filesystem type and accounting in `block_size` units. Untracked capacity is
/// reported as zero; backends must never invent available disk space.
#[derive(Clone, Copy, Default)]
pub struct FsStats {
    pub kind: u64, pub block_size: u64, pub blocks: u64, pub free_blocks: u64,
    pub available_blocks: u64, pub files: u64, pub free_files: u64,
    pub id: u64, pub name_max: u64, pub flags: u64,
}

pub trait Filesystem {
    /// None denotes live/generated contents that cannot be retained. Errors
    /// must prevent serving stale bytes. Called once per VFS read, not per page.
    fn content_version(&self, _handle: u64) -> Result<Option<ContentVersion>, i32> {
        Ok(Some(ContentVersion::LOCAL))
    }
    /// Stable identity across opens, when the backend has one. Otherwise VFS
    /// uses the resolved path. This is distinct from a per-open handle.
    fn file_identity(&self, _handle: u64) -> Option<u64> { None }

    /// Ownership of a stable node returned by directory enumeration or
    /// file_identity, without repeating a pathname walk.
    fn meta_node(&self, _node: u64) -> Option<Meta> { None }

    /// Fresh metadata by stable object identity, without resolving its name.
    /// Return ownership in the same snapshot instead of inspecting twice.
    fn stat_node(&self, _node: u64) -> Option<(Stat, Meta)> { None }

    /// Stop union lookup even on a miss within a kernel-owned namespace.
    fn exclusive_path(&self, _path: &[u8]) -> bool { false }

    /// Entries can change without a VFS mutation (for example process IDs).
    /// Start each new directory enumeration with a fresh listing.
    fn dynamic_directory(&self, _path: &[u8]) -> bool { false }

    /// Optional change token for dynamic directory listings, including entry
    /// metadata. None means a fresh enumeration is required each time.
    fn directory_version(&self, _path: &[u8]) -> Option<u64> { None }

    /// Filesystem format shown in mount diagnostics and the disk OSD.
    fn format_name(&self) -> &'static str { "unknown" }

    fn statfs(&self) -> Result<FsStats, i32> {
        let kind = match self.format_name() {
            "FAT" => 0x4d44,
            "smb2" | "smb2-offline" => 0xff534d42,
            "iso9660" => 0x9660,
            "proc-sys" | "processes" => 0x9fa0,
            "devices" => 0x01021994,
            _ => return Err(-95),
        };
        Ok(FsStats { kind, block_size: 4096, name_max: 255, ..FsStats::default() })
    }


    /// Open a file by its normalized, exact name as resolved by VFS.
    /// Fused Twalk+Topen: returns a fid (`Vnode::handle`).
    fn open(&self, path: &[u8]) -> Option<Vnode>;

    /// Open an opaque node identity previously returned by `readdir`.
    /// Backends without stable node identities retain path-based lookup.
    fn open_node(&self, _node: u64) -> Option<Vnode> { None }

    /// Decode the content of a symlink node. This exposes filesystem format;
    /// interpreting the returned path belongs to the VFS.
    fn readlink_node(&self, _node: u64, _out: &mut [u8]) -> Option<usize> { None }

    /// Root identity and inode-based directory enumeration for filesystems
    /// whose native interface is node-oriented.
    fn root_node(&self) -> Option<u64> { None }
    fn readdir_node(
        &self,
        _node: u64,
        _cookie: u64,
        _out: &mut Vec<DirEntry>,
        _max: usize,
    ) -> Option<u64> {
        None
    }

    /// Read a symbolic link without following its final component.
    /// Returns the number of target bytes copied (there is no trailing NUL).
    fn readlink(&self, _path: &[u8], _out: &mut [u8]) -> Option<usize> {
        None
    }

    /// Look up an object without allocating a persistent open handle.  This
    /// keeps stat/lstat from doing separate directory, symlink, and file
    /// probes, which is especially expensive for block-backed filesystems.
    fn stat(&self, path: &[u8], follow_final: bool) -> Option<Stat> {
        if !follow_final {
            let mut target = alloc::vec![0u8; DIR_PATH_MAX];
            if let Some(size) = self.readlink(path, &mut target) {
                return Some(Stat {
                    mtime: self.mtime(path),
                    size: size as u32,
                    mode: 0o777,
                    is_dir: false,
                    is_symlink: true,
                    ino: 0,
                });
            }
        }
        if self.dir_exists(path) {
            return Some(Stat { mtime: self.mtime(path), size: 0, mode: 0o755, is_dir: true, is_symlink: false, ino: 0 });
        }
        let vnode = self.open(path)?;
        let result = Stat {
            mtime: self.mtime(path),
            size: vnode.size,
            mode: vnode.mode,
            is_dir: false,
            is_symlink: false,
            ino: 0,
        };
        self.clunk(vnode.handle);
        Some(result)
    }

    /// Read from a file identified by handle at given byte offset (Tread).
    fn read(&self, handle: u64, offset: u32, buf: &mut [u8], size: u32) -> i32;

    /// Override file-position behavior for a device; None uses regular-file seek.
    fn seek(&self, _handle: u64, _offset: i64, _whence: i32) -> Option<i64> { None }

    /// Append up to `max` directory entries to `out`, resuming at `cookie`
    /// (`READDIR_START` begins a fresh enumeration). Returns the cookie to
    /// resume from, or `None` once the directory is exhausted.
    ///
    /// The cookie is OPAQUE and filesystem-defined — a backend may use its raw
    /// directory byte offset, tarfs a logical entry index. A caller may only
    /// ever pass back a value this same filesystem handed it; synthesizing
    /// one, or doing arithmetic on one, is meaningless.
    ///
    /// This is deliberately not an "entry at index N" call. That shape forces
    /// every backend to restart the directory on each entry — n opens and
    /// n(n+1)/2 dirent steps to list n files — because a bare index carries
    /// no resumable state. It is also a question ext4 cannot answer cheaply:
    /// htree directories are hash-ordered, so "the 47th entry" only exists by
    /// counting to it.
    ///
    /// Implementations MUST make progress: either append at least one entry,
    /// or return a cookie different from the one passed in (or `None`).
    fn readdir(&self, dir: &[u8], cookie: u64, out: &mut Vec<DirEntry>, max: usize) -> Option<u64>;

    /// Check if a directory path exists.
    fn dir_exists(&self, path: &[u8]) -> bool;

    /// Create (or truncate) a file. Returns vnode on success. Default = R/O.
    fn create(&self, _path: &[u8]) -> Option<Vnode> { None }
    /// Supply initial permissions atomically where supported. VFS still sets
    /// the effective mode for backends which use the default implementation.
    fn create_mode(&self, path: &[u8], _mode: u32) -> Option<Vnode> { self.create(path) }

    /// Change length without changing the open file position.
    fn resize(&self, _handle: u64, _size: u32) -> i32 { -38 }

    /// Does this backend implement `create` at all?
    ///
    /// Distinguishes an unsupported operation from a supported create that
    /// failed. VFS never substitutes another filesystem.
    fn supports_create(&self) -> bool { false }

    /// A stateless sink that accepts and discards every written byte.
    fn discard_sink(&self, _handle: u64) -> bool { false }

    /// Create a directory. Returns 0 on success, negative errno on failure.
    fn mkdir(&self, _path: &[u8]) -> i32 { -38 }
    fn mkdir_mode(&self, path: &[u8], _mode: u32) -> i32 { self.mkdir(path) }

    /// Does this backend implement directory creation?
    fn supports_mkdir(&self) -> bool { false }

    fn rmdir(&self, _path: &[u8]) -> i32 { -38 }
    fn rename(&self, _path: &[u8], _new_path: &[u8]) -> i32 { -38 }
    /// Create a link without interpreting or requiring its target to exist.
    fn symlink(&self, _target: &[u8], _path: &[u8]) -> i32 { -95 }
    fn hard_link(&self, _source: &[u8], _path: &[u8]) -> i32 { -95 }
    fn link_count(&self, _path: &[u8]) -> u32 { 1 }
    fn link_count_node(&self, _node: u64) -> Option<u32> { None }
    fn supports_directory_mutation(&self) -> bool { false }
    fn flush(&self, _path: &[u8]) -> i32 { 0 }
    /// Persist filesystem-wide buffered data and issue a device barrier.
    /// Called after open handles are flushed during orderly shutdown.
    fn sync(&self) -> i32 { 0 }
    /// Commit bounded background writeback without forcing idle devices.
    fn writeback(&self) -> i32 { 0 }
    /// Finish filesystem bookkeeping before poweroff. Backends without an
    /// unmount operation still receive the final sync barrier.
    fn unmount(&self) -> i32 { self.sync() }
    fn mtime(&self, _path: &[u8]) -> Option<u32> { None }
    fn set_mtime(&self, _path: &[u8], _mtime: u32) -> bool { false }
    /// Update supported timestamps persistently; None leaves a field alone.
    fn set_times(&self, path: &[u8], accessed: Option<u32>, modified: Option<u32>) -> i32 {
        if accessed.is_some() { return -95; }
        match modified {
            Some(value) if !self.set_mtime(path, value) => -95,
            _ => 0,
        }
    }
    /// Optional on-disk DOS attributes, independent of Unix ownership/mode.
    fn dos_attributes(&self, _path: &[u8]) -> Option<u8> { None }

    /// Write to a file identified by handle at given byte offset (Twrite).
    /// Returns bytes written, or negative errno. Default = R/O (silently accept).
    fn write(&self, _handle: u64, _offset: u32, data: &[u8]) -> i32 {
        data.len() as i32
    }

    /// Release a fid (Tclunk). Called by the VFS when the last reference to an
    /// open file closes (`close_handle`). Default = no-op, for backends whose
    /// handle owns no per-open resource (TarFs's archive offset). Backends that
    /// allocate per-open server state — an ext inode or an SMB
    /// native fid, a future 9P client — override this to free it.
    fn clunk(&self, _handle: u64) -> i32 { 0 }

    /// Remove a file by path (Tremove). Default = -1 (read-only / unsupported).
    fn remove(&self, _path: &[u8]) -> i32 { -1 }

    /// Ownership/permission facts for `path`, if this filesystem keeps any.
    /// `None` = it has no such concept (a TAR, say), which callers must read
    /// as "cannot be judged", not "permitted".
    fn meta(&self, _path: &[u8]) -> Option<Meta> {
        None
    }

    /// Visit directory metadata from the mount root through `path`, stopping
    /// on a missing component or a rejected ancestor. Backends with object
    /// handles can walk once instead of resolving each prefix from the root.
    fn walk_directory_metadata(&self, path: &[u8], visit: &mut dyn FnMut(Meta, bool) -> bool) -> bool {
        let mut end = 0;
        loop {
            let Some(meta) = self.meta(&path[..end]) else { return false; };
            if !visit(meta, end == path.len()) { return false; }
            if end == path.len() { return true; }
            end = path[end + 1..].iter().position(|&c| c == b'/')
                .map_or(path.len(), |n| end + 1 + n);
        }
    }

    /// Set ownership and mode. False if unsupported or the write failed.
    fn set_meta(&self, _path: &[u8], _uid: u32, _gid: u32, _mode: u32) -> bool {
        false
    }

}

/// Identifies an open file on a filesystem — effectively a 9P fid plus the
/// cached stat fields (`size`, `mode`) the qid/Tstat would carry. An explicit
/// `Tstat` message is deferred until the wire codec needs it.
#[derive(Clone, Copy)]
pub struct Vnode {
    pub handle: u64,  // filesystem-specific opaque handle
    pub size: u32,
    /// POSIX permission bits, optionally including file-type bits for devices.
    /// Carried through from the backing filesystem (TAR's USTAR mode field,
    /// ext4's stat, etc.). Linux personality returns these in stat64.
    pub mode: u16,
}

/// Path metadata used by stat-like calls. Unlike `Vnode`, this does not own a
/// filesystem handle and can describe directories and symbolic links.
#[derive(Clone, Copy)]
pub struct Stat {
    /// Modification time in Unix seconds; None means unavailable.
    pub mtime: Option<u32>,
    pub size: u32,
    pub mode: u16,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Stable VFS inode. Backends may leave this zero; the namespace layer
    /// fills it from the resolved path.
    pub ino: u64,
}

/// Optional native 8.3 alias, already assigned by the backing filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortName([u8; 12]);

impl ShortName {
    pub fn new(name: &[u8]) -> Option<Self> {
        if name.is_empty() || name.len() > 12 || name.contains(&0) { return None; }
        let mut bytes = [0; 12];
        bytes[..name.len()].copy_from_slice(name);
        Some(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..self.0.iter().position(|&byte| byte == 0).unwrap_or(12)]
    }
}

/// Directory entry returned by readdir
pub struct DirEntry {
    pub name: Vec<u8>,
    pub name_len: usize,
    pub short_name: Option<ShortName>,
    pub size: u32,
    pub is_dir: bool,
    /// The entry itself is a symbolic link. `is_dir` describes the entry,
    /// not its target; personalities may choose whether links are transparent.
    pub is_symlink: bool,
    /// POSIX permission bits (same convention as `Vnode::mode`).
    pub mode: u16,
    /// Backend DOS attribute byte, when the filesystem stores one natively.
    /// The VFS fills a derived value while caching directory entries.
    pub dos_attributes: Option<u8>,
    /// Last-modified time, seconds since the Unix epoch. `0` = unknown, which
    /// backends without a clock (tarfs entries predating the field, the COM1
    /// remote backend) report; DOS renders that as an empty date rather than as
    /// 1970, which would look like a real timestamp.
    pub mtime: u32,
    /// Opaque identity supplied by the backing filesystem. A zero identity
    /// means that this backend supports path-based lookup only.
    pub(crate) node: u64,
    /// Filled by the VFS while merging a directory's mounted layers.
    pub(crate) mount_idx: u8,
}

impl DirEntry {
    /// Preserve the backend inode. VFS supplies the mount when it lists the entry.
    pub fn new(name: Vec<u8>, stat: Stat) -> Self {
        Self { name_len: name.len(), name, short_name: None, size: stat.size,
            is_dir: stat.is_dir, is_symlink: stat.is_symlink, mode: stat.mode,
            dos_attributes: None, mtime: stat.mtime.unwrap_or(0), node: stat.ino, mount_idx: 0 }
    }
}

/// Stable inode from a path (FNV-1a, forced nonzero). Same path → same ino,
/// distinct paths → distinct ino (modulo hash collisions) — enough for the
/// dynamic linker's object dedup.
fn path_ino(path: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in path { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    h | 1
}

fn node_ino(mount: u8, node: u64) -> u64 {
    let mut key = [0; 9];
    key[0] = mount;
    key[1..].copy_from_slice(&node.to_le_bytes());
    path_ino(&key)
}

pub(crate) fn directory_entry_ino(directory: &[u8], entry: &DirEntry) -> u64 {
    if entry.mode & 0o170000 == 0o140000 { return entry.node; }
    if entry.node != 0 { return node_ino(entry.mount_idx, entry.node); }
    let name = &entry.name[..entry.name_len];
    if name == b"." { return path_ino(directory); }
    if name == b".." { return path_ino(split_parent_bytes(directory).map_or(b"", |(parent, _)| parent)); }
    let mut hash = 0xcbf29ce484222325u64;
    for byte in directory.iter().copied().chain((!directory.is_empty()).then_some(b'/')).chain(name.iter().copied()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash | 1
}

/// An open file in the global file table
pub struct FileEntry {
    pub vnode: Vnode,
    io: Arc<Mutex<()>>,
    pub offset: u32,
    /// O_APPEND belongs to the shared open file description.
    append: bool,
    /// Includes the backing references held by shared file pages.
    pub refcount: u32,
    /// Stable per-file inode (FNV hash of the path). fstat reports it so the
    /// dynamic linker's (st_dev, st_ino) dedup distinguishes libraries — without
    /// it every file shares ino 0 and ld.so thinks libc == the main binary.
    pub ino: u64,
    cache_id: u64,
    cache_path_based: bool,
    /// Index into the mount table (which filesystem owns this file)
    pub mount_idx: u8,
    /// Decided once at open/create, when the PATH was still in hand: may
    /// RetroOS write through this handle? `write` only receives a handle, so
    /// the verdict has to be remembered rather than re-derived.
    pub writable: bool,
    /// Creation or writes changed the VFS modification time; persist it on flush.
    pub mtime_dirty: bool,
    /// Its old pathname can now name a different inode.
    unlinked: bool,
    pub access: OpenAccess,
    pub share: SharePolicy,
    /// BSD whole-file lock, owned by this open file description.
    flock: u8,
    /// Resolved path retained for path-oriented metadata operations.
    pub path: Vec<u8>,
}

#[derive(Clone, Copy)]
struct FileLock { ino: u64, owner: i32, start: u32, len: u32 }

#[derive(Clone, Copy)]
pub enum OpenAccess { Read, Write, ReadWrite }

#[derive(Clone, Copy)]
pub enum SharePolicy { Compatibility, DenyAll, DenyWrite, DenyRead, DenyNone }

/// How a mount composes with any bindings already at its prefix — Plan 9's
/// mount modes, trimmed to the two we use:
/// - `Replace` — the single-winner mount (Plan 9 MREPL). Mounting `Replace` at
///   a prefix first drops any existing bindings there, so the group has exactly
///   one member. This reproduces the old longest-prefix table bit-for-bit and
///   is the default; every startup mount uses it.
/// - `Union` — stack a layer on top without removing what's there (Plan 9
///   MBEFORE). A union group resolves most-recently-mounted first; `readdir`
///   merges the members (an upper layer shadows a lower one on a name clash).
///
/// (Plan 9's MAFTER — stack at the *bottom* — has no consumer yet.)
#[derive(Clone, Copy, PartialEq)]
enum MountMode { Replace, Union }

/// What a binding points at.
#[derive(Clone, Copy)]
enum BindTarget {
    /// A real filesystem served at this prefix (a mount).
    Server(&'static dyn Filesystem),
    /// A redirect to another namespace path (a bind): a lookup here is retried
    /// as `src_prefix + subpath`, so an existing subtree appears at a second
    /// place (e.g. `bind disk1/games/ → games/`) with no backing fs of its own.
    Alias { src_prefix: &'static [u8] },
}

/// One entry in the namespace: a prefix, what it points at, and its write
/// policy. Bindings are stored oldest-to-newest; reverse iteration is union
/// priority order.
///
/// Prefixes and alias targets are `&'static` — boot-time mounts leak their
/// (one-time, boot-lifetime) prefix, the same discipline the old fixed table
/// used. The table is built entirely at startup before any file is opened, so
/// the `mount_idx` values stored in `file_table` (Vec indices) stay stable —
/// do not mutate the table after boot without revisiting that.
#[derive(Clone, Copy)]
struct Binding {
    prefix: &'static [u8],  // e.g. b"" for root, b"boot/" for sub-mount
    target: BindTarget,
    /// Who decides writes here. Enforced by the VFS itself (see `may_write`) —
    /// never by a driver, and never by a wrapper a mount site could forget.
    access: crate::kernel::fs::grant::WriteAccess,
    mode: MountMode,
    /// Private composition bindings remain addressable by aliases but do
    /// not create synthetic directories in application directory listings.
    listed: bool,
}

struct ResolvedObject {
    mount_idx: u8,
    fs: &'static dyn Filesystem,
    subpath: Vec<u8>,
    stat: Stat,
}

impl ResolvedObject {
    fn new(
        mount_idx: u8,
        fs: &'static dyn Filesystem,
        subpath: &[u8],
        stat: Stat,
    ) -> Option<Self> {
        if subpath.len() > PATH_KEY_MAX { return None; }
        Some(Self { mount_idx, fs, subpath: subpath.to_vec(), stat })
    }

    fn subpath(&self) -> &[u8] {
        &self.subpath
    }
}

/// Maximum members visited in one union group, in priority order.
const MAX_UNION: usize = 8;

/// Alias (bind) expansion depth cap — breaks any accidental bind cycle.
const ALIAS_DEPTH: u8 = 8;

/// Join a bind source and relative suffix. Backend roots are empty paths;
/// other backend paths have no trailing slash, including the bind point itself.
fn compose_alias(src_prefix: &[u8], subpath: &[u8], buf: &mut [u8]) -> Option<usize> {
    let src = if subpath.is_empty() {
        src_prefix.strip_suffix(b"/").unwrap_or(src_prefix)
    } else {
        src_prefix
    };
    let len = src.len().checked_add(subpath.len())?;
    if len > buf.len() { return None; }
    buf[..src.len()].copy_from_slice(src);
    buf[src.len()..len].copy_from_slice(subpath);
    Some(len)
}

/// The cookie that starts a fresh directory enumeration.
pub const READDIR_START: u64 = 0;

/// Entries requested per `Filesystem::readdir` call. Each batch costs one
/// directory open in the backend, so this trades a little scratch memory for
/// far fewer opens: a 341-entry directory takes 6 calls instead of 341.
const READDIR_BATCH: usize = 64;

/// A directory listing owned by the namespace layer. Backends enumerate;
/// name lookup is performed against these retained listings.
enum ChildLookup {
    Cached(usize),
    Live(DirEntry),
}

struct DirCache {
    entries: Vec<DirEntry>,
    // Index only metadata positions, not names or file contents. Equal keys
    // include every hard-link name in this listing.
    files_by_node: Vec<((u8, u64), usize)>,
    names: BTreeMap<Vec<u8>, usize>,
    /// Resolved once with the listing. Namespace invalidation must not walk
    /// and allocate bind paths again for every cached directory.
    sources: Vec<(u8, Vec<u8>)>,
    versions: Vec<Option<u64>>,
}

impl DirCache {
    fn new(
        entries: Vec<DirEntry>,
        names: BTreeMap<Vec<u8>, usize>,
        sources: Vec<(u8, Vec<u8>)>,
        versions: Vec<Option<u64>>,
    ) -> Self {
        let mut files_by_node: Vec<_> = entries.iter().enumerate()
            .filter(|(_, entry)| !entry.is_dir)
            .map(|(index, entry)| ((entry.mount_idx, entry.node), index)).collect();
        files_by_node.sort_unstable_by_key(|entry| entry.0);
        Self { entries, files_by_node, names, sources, versions }
    }
}

/// Fallback filesystem for "nothing mounted": every lookup misses.
struct EmptyFs;
impl Filesystem for EmptyFs {
    fn open(&self, _path: &[u8]) -> Option<Vnode> { None }
    fn read(&self, _h: u64, _o: u32, _b: &mut [u8], _s: u32) -> i32 { -2 }
    fn readdir(&self, _d: &[u8], _c: u64, _o: &mut Vec<DirEntry>, _m: usize) -> Option<u64> { None }
    fn dir_exists(&self, _path: &[u8]) -> bool { false }
}
static EMPTY_FS: EmptyFs = EmptyFs;

// ============================================================================
// The VFS singleton
// ============================================================================

/// All VFS state, behind one lock. See the module docs for the locking model.
struct Vfs {
    /// The namespace: an ordered, stackable, bind-capable mount table (the
    /// composer). Built at startup; a Replace group is a single member.
    mounts: Vec<Binding>,
    /// Metadata overrides for backends which cannot persist it.
    modes: BTreeMap<Vec<u8>, u32>,
    mtimes: BTreeMap<Vec<u8>, u32>,
    dos_attributes: BTreeMap<Vec<u8>, u8>,
    locks: Vec<FileLock>,
    record_locks: crate::kernel::fs::record_locks::Table,
    /// Stable open-file indices. Closed slots are reused and the table grows
    /// with demand; process handle limits belong to each process's fd/JFT.
    file_table: Vec<FileEntry>,
    file_pages: BTreeMap<mapping::Key, mapping::Page>,
    /// Number of shared cache pages retaining each backing handle. Private
    /// aliases and ordinary cached file contents do not pin a handle.
    mapped_handles: BTreeMap<i32, usize>,
    clean_pages: crate::kernel::cache::Lru<mapping::Key>,
    validated_versions: BTreeMap<(u8, u64), ContentVersion>,
    cached_paths: BTreeMap<(u8, u64), Vec<u8>>,
    page_clock: u64,
    dir_cache: BTreeMap<Vec<u8>, DirCache>,
    /// Changes whenever directory-visible metadata may have changed. DOS's
    /// 8.3 cache keys off this so a file grown after create is not forever
    /// reported with its original zero size.
    dir_generation: u64,
}

impl Vfs {
    const fn new() -> Self {
        Vfs {
            mounts: Vec::new(),
            modes: BTreeMap::new(),
            mtimes: BTreeMap::new(),
            dos_attributes: BTreeMap::new(),
            locks: Vec::new(),
            record_locks: crate::kernel::fs::record_locks::Table::new(),
            file_table: Vec::new(),
            file_pages: BTreeMap::new(),
            mapped_handles: BTreeMap::new(),
            clean_pages: crate::kernel::cache::Lru::new(),
            validated_versions: BTreeMap::new(),
            cached_paths: BTreeMap::new(),
            page_clock: 0,
            dir_cache: BTreeMap::new(),
            dir_generation: 0,
        }
    }

    // ── mount table (namespace composer) ─────────────────────────────────

    /// Lookup policy over the resolved namespace layers. Alias traversal is
    /// owned by visit_layers; backend lookup only sees a relative path.
    fn resolve_object(&self, path: &[u8], depth: u8) -> Option<ResolvedObject> {
        let mut result = None;
        self.visit_layers(path, depth, &mut |index, fs, subpath| {
            let stat = if subpath.is_empty() {
                Some(Stat {
                    mtime: fs.mtime(subpath),
                    size: 0, mode: 0o755, is_dir: true, is_symlink: false,
                    ino: fs.root_node().unwrap_or(0),
                })
            } else {
                fs.stat(subpath, false)
            };
            result = stat.and_then(|stat| ResolvedObject::new(index, fs, subpath, stat));
            result.is_some()
        });
        result
    }

    /// A directory entry already proved existence and identified its layer.
    fn resolve_listed(
        &self,
        path: &[u8],
        depth: u8,
        mount_idx: u8,
        stat: Stat,
    ) -> Option<ResolvedObject> {
        let mut result = None;
        self.visit_layers(path, depth, &mut |index, fs, subpath| {
            if index != mount_idx { return false; }
            result = ResolvedObject::new(index, fs, subpath, stat);
            result.is_some()
        });
        result
    }

    /// Resolve namespace bindings in priority order. This is the only place
    /// that selects prefixes or expands aliases. Consumers receive canonical
    /// backend-relative paths; returning true stops the walk.
    fn visit_layers(
        &self,
        path: &[u8],
        depth: u8,
        visit: &mut LayerVisitor<'_>,
    ) -> bool {
        let mut ceiling = usize::MAX;
        loop {
            let Some(best) = self.mounts.iter()
                .filter(|b| b.prefix.len() < ceiling && match_prefix(b.prefix, path).is_some())
                .map(|b| b.prefix.len()).max()
            else { return false };
            let mut count = 0;
            for (index, binding) in self.mounts.iter().enumerate().rev() {
                if binding.prefix.len() != best { continue; }
                let Some(start) = match_prefix(binding.prefix, path) else { continue };
                if count == MAX_UNION { return false; }
                count += 1;
                let subpath = &path[start..];
                let done = match binding.target {
                    BindTarget::Server(fs) => visit(index as u8, fs, subpath) || fs.exclusive_path(subpath),
                    BindTarget::Alias { src_prefix } if depth != 0 => {
                        // Alias recursion is capped at eight levels. Keep its 1 KiB
                        // temporary off the heap rather than allocate/free on every
                        // cached path component.
                        let mut rewritten = [0; PATH_KEY_MAX];
                        compose_alias(src_prefix, subpath, &mut rewritten)
                            .is_some_and(|len| self.visit_layers(&rewritten[..len], depth - 1, visit))
                    }
                    BindTarget::Alias { .. } => false,
                };
                if done { return true; }
                if binding.mode == MountMode::Replace { return false; }
            }
            // A union at a deeper prefix includes the enclosing filesystem.
            // A replacement terminates above, even when its lookup missed.
            ceiling = best;
        }
    }

    /// Select the first writable layer for namespace mutations. Permission
    /// checks still apply to the selected object/parent. If every layer is
    /// read-only, return the first so callers report the normal access error.
    fn resolve_create_layer(&self, path: &[u8]) -> (u8, &'static dyn Filesystem, Vec<u8>) {
        let mut first = None;
        let mut writable = None;
        self.visit_layers(path, ALIAS_DEPTH, &mut |index, fs, subpath| {
            if first.is_none() { first = Some((index, fs, subpath.to_vec())); }
            if matches!(self.mounts[index as usize].access, WriteAccess::None) {
                return false;
            }
            writable = Some((index, fs, subpath.to_vec()));
            true
        });
        writable.or(first).unwrap_or((0, &EMPTY_FS, path.to_vec()))
    }

    /// If `parent/<name>` (case-insensitive) is itself a mount/bind point,
    /// return its directory component (e.g. parent=`home/retroos`, name=`BOOT`
    /// → `b"boot"`). DFS uses this so a VFS mount point is a traversable
    /// directory even though the parent's *backing* fs has no such readdir
    /// entry. Both Server and Alias bindings expose their prefix here.
    fn mount_child(&self, parent: &[u8], name: &[u8]) -> Option<&'static [u8]> {
        let mut par = parent;
        while par.first() == Some(&b'/') { par = &par[1..]; }
        while par.last() == Some(&b'/') { par = &par[..par.len() - 1]; }
        for b in &self.mounts {
            let prefix: &'static [u8] = b.prefix;
            // Drop the trailing slash mount prefixes carry.
            let p: &'static [u8] = if prefix.last() == Some(&b'/') {
                &prefix[..prefix.len() - 1]
            } else { prefix };
            if p.is_empty() { continue; } // root mount: no child name
            let (dir, last): (&[u8], &'static [u8]) = match p.iter().rposition(|&b| b == b'/') {
                Some(idx) => (&p[..idx], &p[idx + 1..]),
                None => (&b""[..], p),
            };
            if eq_ignore_case(dir, par) && eq_ignore_case(last, name) {
                return Some(last);
            }
        }
        None
    }

    /// May RetroOS write `subpath` on mount `midx`? THE enforcement point:
    /// File-content changes use the owner/write grant. Namespace operations
    /// check directory permissions through may_write_parent/check_remove.
    ///
    /// No grant on the mount means nothing on it is writable.
    fn may_write(&self, midx: u8, subpath: &[u8]) -> bool {
        let _sample = crate::kernel::event_profile::FileIoScope::start(40, 0);
        match self.mounts[midx as usize].access {
            WriteAccess::None => false,
            WriteAccess::Delegated => true,
            WriteAccess::Granted(grant) => {
                let fs = self.mount_fs(midx);
                fs.meta(subpath).is_some_and(|m| grant.allows(&m))
            }
        }
    }

    /// Namespace mutations require write and search permission on the parent.
    fn may_write_parent(&self, midx: u8, subpath: &[u8]) -> bool {
        let Some(parent) = crate::kernel::fs::grant::parent_of(subpath) else { return false; };
        match self.mounts[midx as usize].access {
            WriteAccess::None => false,
            WriteAccess::Delegated => true,
            WriteAccess::Granted(grant) => {
                let fs = self.mount_fs(midx);
                fs.walk_directory_metadata(parent, &mut |meta, final_component| {
                    grant.directory_access(&meta, if final_component { 3 } else { 1 })
                })
            }
        }
    }

    fn check_remove(&self, midx: u8, path: &[u8]) -> Result<(), i32> {
        if matches!(self.mounts[midx as usize].access, WriteAccess::None) { return Err(-30); }
        if !self.may_write_parent(midx, path) { return Err(-13); }
        if let WriteAccess::Granted(grant) = self.mounts[midx as usize].access {
            let fs = self.mount_fs(midx);
            let parent = crate::kernel::fs::grant::parent_of(path).and_then(|p| fs.meta(p)).ok_or(-13)?;
            let victim = fs.meta(path).ok_or(-2)?;
            if !grant.may_remove(&parent, &victim) { return Err(-1); }
        }
        Ok(())
    }

    /// Stamp a newly created object as RetroOS's own, so it can be reopened
    /// for writing later.
    fn claim(&self, midx: u8, subpath: &[u8]) -> bool {
        let WriteAccess::Granted(grant) = self.mounts[midx as usize].access else { return true };
        let fs = self.mount_fs(midx);
        fs.meta(subpath).is_some_and(|m| {
            let mode = grant.claim_mode(m.mode);
            (m.uid == grant.uid() && m.mode == mode)
                || fs.set_meta(subpath, grant.uid(), m.gid, mode)
        })
    }

    fn mount_prefix_by_handle(&self, handle: i32) -> Option<&'static [u8]> {
        let entry = self.file_table.get(usize::try_from(handle).ok()?)?;
        if entry.refcount == 0 { return None; }
        // Handles retain the public path even when a bind resolves onto a
        // hidden mountfs server. DOS drive identity follows that public view.
        self.mounts.iter()
            .filter(|mount| mount.listed && match_prefix(mount.prefix, &entry.path).is_some())
            .max_by_key(|mount| mount.prefix.len())
            .map(|mount| mount.prefix)
    }

    fn mount_fs(&self, idx: u8) -> &'static dyn Filesystem {
        match self.mounts[idx as usize].target {
            BindTarget::Server(fs) => fs,
            // A file handle only ever records a Server member (open resolves
            // through Alias to the fs that actually held the file).
            BindTarget::Alias { .. } => panic!("VFS: file handle points at a bind alias"),
        }
    }

    /// Add a binding. `Replace` first drops any existing bindings at the exact
    /// same prefix (single-winner); `Union` stacks on top. The whole table is
    /// built at startup before any open, so this never reindexes live handles.
    fn add_binding(&mut self, prefix: &'static [u8], target: BindTarget, mode: MountMode) {
        self.validated_versions.clear();
        self.drop_clean_pages();
        if mode == MountMode::Replace {
            self.mounts.retain(|b| !eq_ignore_case(b.prefix, prefix));
        }
        self.mounts.push(Binding {
            prefix,
            target,
            mode,
            access: WriteAccess::Delegated,
            listed: true,
        });
        // Startup may inspect CONFIG before adding runtime/host mounts.
        // Cached directory entries also carry mount indices, which Replace
        // can shift even when a cached path is outside the replaced subtree.
        self.invalidate_dir_cache();
    }

    fn mount(&mut self, prefix: &'static [u8], fs: &'static dyn Filesystem) {
        self.add_binding(prefix, BindTarget::Server(fs), MountMode::Replace);
    }

    fn mount_union(&mut self, prefix: &'static [u8], fs: &'static dyn Filesystem) {
        self.add_binding(prefix, BindTarget::Server(fs), MountMode::Union);
    }

    fn bind(&mut self, prefix: &'static [u8], src_prefix: &'static [u8], mode: MountMode) {
        self.add_binding(prefix, BindTarget::Alias { src_prefix }, mode);
    }

    // ── file table ───────────────────────────────────────────────────────

    fn alloc_file_entry(&self) -> usize {
        self.file_table.iter().position(|entry| entry.refcount == 0)
            .unwrap_or(self.file_table.len())
    }

    fn backend_path_id(&self, mount: u8, path: &[u8]) -> u64 {
        let mut identity = path_ino(path);
        self.visit_layers(path, ALIAS_DEPTH, &mut |index, _, subpath| {
            if index != mount { return false; }
            identity = path_ino(subpath);
            true
        });
        identity
    }

    fn install_handle(
        &mut self,
        path: &[u8],
        ino: u64,
        mount_idx: u8,
        vnode: Vnode,
        writable: bool,
    ) -> i32 {
        let index = self.alloc_file_entry();
        let identity = self.mount_fs(mount_idx).file_identity(vnode.handle);
        // A cache identity need not be the namespace's reported inode. SMB
        // exposes a server file ID for caching but retains path-based stat.
        // Native node metadata, when provided, establishes the common ID.
        let inode = identity.filter(|node| self.mount_fs(mount_idx).stat_node(*node).is_some())
            .map_or(ino, |node| node_ino(mount_idx, node));
        let cache_id = identity.unwrap_or_else(|| self.backend_path_id(mount_idx, path));
        let io = self.file_table.iter().find(|entry|
            entry.refcount != 0 && entry.mount_idx == mount_idx && entry.cache_id == cache_id)
            .map(|entry| entry.io.clone()).unwrap_or_else(|| Arc::new(Mutex::new(())));
        let entry = FileEntry {
            vnode,
            io,
            offset: 0,
            append: false,
            refcount: 1,
            ino: inode,
            cache_id,
            cache_path_based: identity.is_none(),
            mount_idx,
            writable,
            mtime_dirty: false,
            unlinked: false,
            access: OpenAccess::Read,
            share: SharePolicy::DenyNone,
            flock: 0,
            path: path.to_vec(),
        };
        if index == self.file_table.len() {
            self.file_table.push(entry);
        } else {
            self.file_table[index] = entry;
        }
        index as i32
    }

    /// Drop one reference to a file-table entry; at refcount 0 release the slot
    /// and `clunk` the backing fid (Tclunk).
    ///
    /// This is correct because every `open()` gets its *own* fid — there is no
    /// shared-fid cache — so refcount 0 means the last reference to *this* fid
    /// is gone. `dup`/`fork` share one file-table entry (refcount > 1), so the
    /// fid is clunked exactly once, when the last of them closes; two
    /// independent opens of the same path hold distinct fids and clunk
    /// independently.
    fn close_handle(&mut self, idx: i32) -> i32 {
        if idx < 0 || (idx as usize) >= self.file_table.len() { return -9; }
        let i = idx as usize;
        if self.file_table[i].refcount == 0 { return -9; }
        let flushed = if self.file_table[i].refcount == 1 && self.file_table[i].mtime_dirty {
            self.sync_close_metadata(idx)
        } else { 0 };
        self.file_table[i].refcount -= 1;
        if self.file_table[i].refcount == 0 {
            self.locks.retain(|l| l.owner != idx);
            let handle = self.file_table[i].vnode.handle;
            let midx = self.file_table[i].mount_idx;
            let closed = self.mount_fs(midx).clunk(handle);
            self.forget_empty_cache_file((midx, self.file_table[i].cache_id));
            if flushed < 0 || closed < 0 { self.drop_clean_pages(); }
            return if flushed < 0 { flushed } else { closed };
        }
        0
    }

    /// Flush all open handles, then each mounted server. A failing write must
    /// be reported to the shutdown path rather than called a clean poweroff.
    fn shutdown_all(&mut self) -> i32 {
        let mut failed = false;
        for idx in 0..self.file_table.len() {
            if self.file_table[idx].refcount != 0 && self.flush_handle(idx as i32) < 0 {
                failed = true;
            }
        }
        for binding in &self.mounts {
            if let BindTarget::Server(fs) = binding.target
                && fs.unmount() < 0
            {
                failed = true;
            }
        }
        if failed { -5 } else { 0 }
    }

    fn add_ref(&mut self, idx: i32) {
        if idx >= 0 && (idx as usize) < self.file_table.len() {
            self.file_table[idx as usize].refcount += 1;
        }
    }

    // ── dir cache ────────────────────────────────────────────────────────

    fn invalidate_dir_cache(&mut self) {
        if super::startup::profile_enabled() {
            for path in self.dir_cache.keys() { super::event_profile::directory_event(path, 9, 1); }
        }
        self.dir_cache.clear();
        self.dir_generation = self.dir_generation.wrapping_add(1);
    }

    /// Metadata changes must refresh other names of the same inode, including
    /// hard links and bind aliases, without evicting unrelated filesystems.
    fn invalidate_metadata_cache(&mut self, path: &[u8]) {
        let entry = split_parent_bytes(path).and_then(|(parent, name)| self.cached_child(parent, name));
        let Some(entry) = entry else { self.invalidate_dir_cache(); return; };
        let fs = self.mount_fs(entry.mount_idx);
        let mut cached = core::mem::take(&mut self.dir_cache);
        cached.retain(|path, directory| {
            let keep = !directory.entries.iter().any(|child| {
            core::ptr::eq(self.mount_fs(child.mount_idx), fs)
                && (entry.node == 0 || child.node == 0 || child.node == entry.node)
            });
            if !keep { super::event_profile::directory_event(path, 6, 1); }
            keep
        });
        self.dir_cache = cached;
        self.dir_generation = self.dir_generation.wrapping_add(1);
    }

    /// Namespace edits affect the containing directory and the entry for
    /// that directory, not every directory on every mounted filesystem.
    /// Compare backend-relative paths so bind aliases are invalidated too.
    fn invalidate_path_cache(&mut self, path: &[u8], subtree: bool) {
        let Some((parent, _)) = split_parent_bytes(path) else {
            self.invalidate_dir_cache();
            return;
        };
        let mut targets = Vec::new();
        self.visit_layers(path, ALIAS_DEPTH, &mut |idx, _, subpath| {
            if let Some((parent, _)) = split_parent_bytes(subpath) {
                targets.push((idx, subpath.to_vec(), parent.to_vec(),
                    split_parent_bytes(parent).map(|(grandparent, _)| grandparent.to_vec())));
            }
            false
        });
        let mut cached = core::mem::take(&mut self.dir_cache);
        cached.retain(|name, directory| {
            // Synthetic mount ancestors have no backend-relative counterpart.
            let keep = name.as_slice() != parent && !directory.sources.iter().any(|(idx, subpath)| {
                targets.iter().any(|(mount, path, parent, grandparent)| {
                    if *mount != *idx && !core::ptr::eq(self.mount_fs(*mount), self.mount_fs(*idx)) { return false; }
                    subpath == parent || grandparent.as_deref() == Some(subpath.as_slice())
                        || subtree && (subpath == path || subpath.strip_prefix(path.as_slice())
                            .is_some_and(|tail| tail.starts_with(b"/")))
                })
            });
            if !keep { super::event_profile::directory_event(name, 5, 1); }
            keep
        });
        self.dir_cache = cached;
        self.dir_generation = self.dir_generation.wrapping_add(1);
    }

    /// A write changes one inode's metadata, not the namespace. Keep cached
    /// names (including negative lookups) and update every listed hard link
    /// and bind alias of that inode. Path-only backends retain invalidation.
    fn refresh_written_file(&mut self, handle: i32) {
        let _sample = super::event_profile::FileIoScope::start(super::event_profile::WRITE_REFRESH, 0);
        let entry = &self.file_table[handle as usize];
        let mount = entry.mount_idx;
        let Some(identity) = self.mount_fs(mount).file_identity(entry.vnode.handle) else {
            // Path-only filesystems have no hard-link identities to refresh.
            // Retire the affected directory views, including bind aliases.
            // A session TEMP write must not evict Linux header/library names.
            let path = entry.path.clone();
            self.invalidate_path_cache(&path, false);
            return;
        };
        let size = entry.vnode.size;
        let modified = if entry.unlinked { None } else { self.mtimes.get(&entry.path).copied() };
        self.dir_cache.retain(|path, directory| {
            // An exact file bind deliberately discards the shadowed node.
            // Re-read that listing rather than retaining unknown metadata.
            if directory.files_by_node.binary_search_by_key(&(mount, 0), |entry| entry.0).is_ok() {
                super::event_profile::directory_event(path, 7, 1);
                return false;
            }
            let key = (mount, identity);
            let first = directory.files_by_node.partition_point(|entry| entry.0 < key);
            for &(_, index) in directory.files_by_node[first..].iter().take_while(|entry| entry.0 == key) {
                let child = &mut directory.entries[index];
                child.size = size;
                if let Some(time) = modified { child.mtime = time; }
            }
            true
        });
        self.dir_generation = self.dir_generation.wrapping_add(1);
    }

    fn ownership(&mut self, path: &[u8], follow_final: bool) -> Option<(u32, u32)> {
        let path = self.resolve_symlinks(path, follow_final)?;
        self.ownership_resolved(&path)
    }

    fn ownership_resolved(&mut self, path: &[u8]) -> Option<(u32, u32)> {
        if let Some((parent, name)) = split_parent_bytes(path)
            && let Some(entry) = self.cached_child(parent, name)
            && entry.node != 0
            && let Some(meta) = self.mount_fs(entry.mount_idx).meta_node(entry.node)
        {
            return Some((meta.uid, meta.gid));
        }
        let mut owner = None;
        self.visit_layers(path, ALIAS_DEPTH, &mut |_, fs, subpath| {
            owner = fs.meta(subpath).map(|meta| (meta.uid, meta.gid));
            owner.is_some()
        });
        owner
    }

    fn cached_directory_node(&self, dir: &[u8], mount_idx: u8) -> Option<u64> {
        let (parent, name) = split_parent_bytes(dir)?;
        let cached = self.dir_cache.get(parent)?;
        let entry = cached.entries.get(*cached.names.get(name)?)?;
        (entry.mount_idx == mount_idx && entry.node != 0 && entry.is_dir)
            .then_some(entry.node)
    }

    /// Populate the directory cache for `dir` (single pass). Layers, top to
    /// bottom (a name from a higher layer shadows the same name lower down),
    /// followed by synthesized mount/bind-point directories. Writable RAM
    /// overlays are ordinary members of that union stack.
    fn populate_dir_cache(&mut self, dir: &[u8]) {
        let sample = crate::kernel::event_profile::file_io_start();
        let mut entries: Vec<DirEntry> = Vec::new();
        let mut visible_names: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut sources = Vec::new();
        let mut versions = Vec::new();

        // Union merge: visit every member of the group in priority order (most
        // recent first); an upper layer shadows a lower one on a name clash.
        // For a Replace group this is just the one backing fs (== old behavior).
        self.visit_layers(dir, ALIAS_DEPTH, &mut |idx, fs, subpath| {
            sources.push((idx, subpath.to_vec()));
            // Snapshot before enumerating: concurrent changes force a refresh
            // at the next enumeration, rather than blessing a stale listing.
            versions.push(fs.directory_version(subpath));
            let mut batch: Vec<DirEntry> = Vec::new();
            let mut cookie = READDIR_START;
            // A backend can report inode identities and still list by path.
            let directory_node = fs.root_node().and_then(|root| {
                if subpath.is_empty() { Some(root) } else { self.cached_directory_node(dir, idx) }
            });
            loop {
                batch.clear();
                let next = if let Some(node) = directory_node {
                    fs.readdir_node(node, cookie, &mut batch, READDIR_BATCH)
                } else {
                    fs.readdir(subpath, cookie, &mut batch, READDIR_BATCH)
                };
                for mut e in batch.drain(..) {
                    e.mount_idx = idx;
                    let mut child = dir.to_vec();
                    if !child.is_empty() && child.last() != Some(&b'/') { child.push(b'/'); }
                    child.extend_from_slice(&e.name[..e.name_len]);
                    // A live namespace also masks lower-layer directory entries.
                    let mut owner = None;
                    self.visit_layers(&child, ALIAS_DEPTH, &mut |candidate, layer, subpath| {
                        if !layer.exclusive_path(subpath) { return false; }
                        owner = Some(candidate);
                        true
                    });
                    if owner.is_some_and(|owner| owner != idx) { continue; }
                    if let Some(&mode) = self.modes.get(&child) { e.mode = mode as u16; }
                    if let Some(&mtime) = self.mtimes.get(&child) { e.mtime = mtime; }
                    e.dos_attributes = Some(self.dos_attributes.get(&child).copied()
                        .or(e.dos_attributes)
                        .unwrap_or_else(|| default_dos_attributes(&e.name[..e.name_len], u32::from(e.mode), e.is_dir)));
                    if claim_visible_name(
                        &mut visible_names,
                        &e.name[..e.name_len],
                        entries.len(),
                    ) {
                        entries.push(e);
                    }
                }
                match next {
                    // A backend that neither advanced its cookie nor produced
                    // an entry would spin here forever. The trait forbids it;
                    // this makes a buggy backend a truncated listing rather
                    // than a hung kernel.
                    Some(c) if c != cookie => cookie = c,
                    _ => break,
                }
            }
            false
        });

        if crate::kernel::net::local::has_nodes() {
            let (idx, key) = self.local_key(dir);
            for (name, node) in crate::kernel::net::local::children(key.0, &key.1) {
                if claim_visible_name(&mut visible_names, &name, entries.len()) {
                    entries.push(DirEntry { name_len: name.len(), name, short_name: None,
                        size: 0, is_dir: false, is_symlink: false, mode: node.mode,
                        node: node.ino, mount_idx: idx, mtime: node.mtime, dos_attributes: None });
                }
            }
        }

        // Synthesize mount points and missing ancestors beneath `dir`.
        for b in &self.mounts {
            if !b.listed { continue; }
            if let Some(name) = mount_child_in_dir(b.prefix, dir)
                && claim_visible_name(&mut visible_names, name, entries.len()) {
                let name_len = name.len();
                let mut de = DirEntry {
                    name: alloc::vec![0; name_len], name_len, size: 0, is_dir: true,
                    short_name: None,
                    is_symlink: false, mode: 0o755,
                    dos_attributes: Some(0x10),
                    mtime: 0,
                    node: 0,
                    mount_idx: 0,
                };
                de.name[..name_len].copy_from_slice(&name[..name_len]);
                entries.push(de);
            }
        }

        // An exact file bind may be absent from the backing directory, or
        // replace a file with different metadata. Resolve its target before
        // caching: synthetic mount ancestors are directories, file binds are
        // not. In particular, a bound BOOT.INI must not become a directory fd.
        for entry in &mut entries {
            let mut child = dir.to_vec();
            if !child.is_empty() && !child.ends_with(b"/") { child.push(b'/'); }
            child.extend_from_slice(&entry.name[..entry.name_len]);
            if self.mounts.iter().any(|binding| {
                eq_ignore_case(binding.prefix.strip_suffix(b"/").unwrap_or(binding.prefix), &child)
            }) && let Some(object) = self.resolve_object(&child, ALIAS_DEPTH) {
                entry.size = object.stat.size;
                entry.mode = self.modes.get(&child).copied().unwrap_or(u32::from(object.stat.mode)) as u16;
                entry.is_dir = object.stat.is_dir;
                entry.is_symlink = object.stat.is_symlink;
                entry.mtime = self.mtimes.get(&child).copied().or_else(|| object.fs.mtime(object.subpath())).unwrap_or(0);
                entry.dos_attributes = self.dos_attributes.get(&child).copied().or_else(|| object.fs.dos_attributes(object.subpath()));
                entry.mount_idx = object.mount_idx;
                // The original directory's node belongs to the shadowed fs.
                entry.node = 0;
            }
        }

        crate::kernel::event_profile::file_io_finish(38, entries.len(), sample);
        if let Some(start) = sample {
            super::event_profile::directory_event(dir, 2, 1);
            super::event_profile::directory_event(dir, 3, entries.len() as u64);
            super::event_profile::directory_event(dir, 4, super::portio::now_ns().saturating_sub(start));
        }
        self.dir_cache.insert(dir.to_vec(), DirCache::new(entries, visible_names, sources, versions));
    }

    fn directory_tail(&mut self, dir: &[u8], index: usize) -> Option<&[DirEntry]> {
        if index == 0 && self.dir_cache.get(dir).is_some_and(|cached| {
            cached.sources.iter().zip(&cached.versions).any(|((idx, path), version)| {
                let fs = self.mount_fs(*idx);
                fs.dynamic_directory(path) && (version.is_none() || fs.directory_version(path) != *version)
            })
        }) {
            self.dir_cache.remove(dir);
            super::event_profile::directory_event(dir, 8, 1);
        }
        let cached = self.dir_cache.contains_key(dir);
        super::event_profile::directory_event(dir, usize::from(!cached), 1);
        if !cached { self.populate_dir_cache(dir); }
        self.dir_cache.get(dir)?.entries.get(index..)
    }

    fn readdir(&mut self, dir: &[u8], index: usize) -> Option<DirEntry> {
        self.directory_tail(dir, index)?.first().map(clone_dir_entry)
    }

    fn visit_directory(&mut self, dir: &[u8], index: usize,
        mut visit: impl FnMut(usize, &DirEntry) -> bool) -> usize
    {
        let Some(resolved) = self.resolve_symlinks(dir, true) else { return index; };
        let Some(entries) = self.directory_tail(&resolved, index) else { return index; };
        let mut next = index;
        for entry in entries {
            if !visit(next, entry) { break; }
            next += 1;
        }
        next
    }

    fn local_key(&self, path: &[u8]) -> (u8, crate::kernel::net::local::Address) {
        let (idx, fs, subpath) = self.resolve_create_layer(path);
        (idx, (core::ptr::from_ref(fs).cast::<()>() as usize, subpath))
    }

    fn local_entry(&self, path: &[u8], name: &[u8]) -> Option<DirEntry> {
        if !crate::kernel::net::local::has_nodes() { return None; }
        let (idx, key) = self.local_key(path);
        let node = crate::kernel::net::local::node(&key)?;
        Some(DirEntry { name: name.to_vec(), name_len: name.len(), short_name: None,
            size: 0, is_dir: false, is_symlink: false, mode: node.mode,
            node: node.ino, mount_idx: idx, mtime: node.mtime, dos_attributes: None })
    }

    fn lookup_child(&mut self, parent: &[u8], name: &[u8]) -> Option<ChildLookup> {
        // Kernel-owned live namespaces must bypass cached lower-layer entries,
        // including negative lookups and task IDs created since the last listing.
        let mut path = parent.to_vec();
        if !path.is_empty() { path.push(b'/'); }
        path.extend_from_slice(name);
        if let Some(entry) = self.local_entry(&path, name) { return Some(ChildLookup::Live(entry)); }
        let mut live = None;
        self.visit_layers(&path, ALIAS_DEPTH, &mut |idx, fs, subpath| {
            if !fs.exclusive_path(subpath) { return false; }
            live = Some(fs.stat(subpath, false).map(|stat| DirEntry {
                name: name.to_vec(), name_len: name.len(), short_name: None,
                size: stat.size, is_dir: stat.is_dir, is_symlink: stat.is_symlink,
                mode: stat.mode, dos_attributes: None, mtime: stat.mtime.unwrap_or(0),
                node: 0, mount_idx: idx,
            }));
            true
        });
        if let Some(entry) = live { return entry.map(ChildLookup::Live); }
        let cached = self.dir_cache.contains_key(parent);
        super::event_profile::directory_event(parent, usize::from(!cached), 1);
        if !cached {
            self.populate_dir_cache(parent);
        }
        let cached = self.dir_cache.get(parent)?;
        if let Some(index) = cached.names.get(name) {
            return Some(ChildLookup::Cached(*index));
        }
        // Private mount points are omitted from listings, but direct lookup
        // still walks their synthetic ancestors (e.g. mountfs/1/file).
        let name = self.mounts.iter().find_map(|binding| {
            mount_child_in_dir(binding.prefix, parent)
                .filter(|child| eq_ignore_case(child, name))
        })?;
        Some(ChildLookup::Live(DirEntry {
            name: name.to_vec(), name_len: name.len(), short_name: None,
            size: 0, is_dir: true, is_symlink: false, mode: 0o755,
            dos_attributes: Some(0x10), mtime: 0, node: 0, mount_idx: 0,
        }))
    }

    fn cached_child(&mut self, parent: &[u8], name: &[u8]) -> Option<DirEntry> {
        match self.lookup_child(parent, name)? {
            ChildLookup::Cached(index) => self.dir_cache.get(parent)?.entries.get(index).map(clone_dir_entry),
            ChildLookup::Live(entry) => Some(entry),
        }
    }

    /// Recover the spelling of a case-insensitive path from the existing
    /// namespace cache. Links remain in the returned pathname, but lookup of
    /// their descendants uses the resolved target directory.
    fn resolve_case_path(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        if path.contains(&0) { return None; }
        let mut canonical = Vec::with_capacity(path.len());
        let mut resolved = Vec::with_capacity(path.len());
        let mut cursor = 0;
        while let Some((begin, end)) = next_path_component(path, cursor) {
            cursor = end;
            let name = &path[begin..end];
            if name == b".." { return None; }
            let lower = name.to_ascii_lowercase();
            let entry = self.cached_child(&resolved, name)
                .or_else(|| (lower != name).then(|| self.cached_child(&resolved, &lower)).flatten())
                .or_else(|| self.dir_cache.get(resolved.as_slice())?.entries.iter()
                    .find(|entry| eq_ignore_case(&entry.name[..entry.name_len], name))
                    .map(clone_dir_entry))?;
            if !canonical.is_empty() { canonical.push(b'/'); }
            canonical.extend_from_slice(&entry.name[..entry.name_len]);
            if entry.is_symlink {
                resolved = self.resolve_symlinks(&canonical, true)?;
            } else {
                if !resolved.is_empty() { resolved.push(b'/'); }
                resolved.extend_from_slice(&entry.name[..entry.name_len]);
            }
        }
        Some(canonical)
    }

    fn readlink_entry(&self, path: &[u8], entry: &DirEntry, out: &mut [u8]) -> Option<usize> {
        if entry.node != 0
            && let Some(len) = self.mount_fs(entry.mount_idx).readlink_node(entry.node, out)
        {
            return Some(len);
        }
        let object = self.resolve_listed(path, ALIAS_DEPTH, entry.mount_idx, Stat {
            mtime: (entry.mtime != 0).then_some(entry.mtime),
            size: entry.size,
            mode: entry.mode,
            is_dir: entry.is_dir,
            is_symlink: entry.is_symlink,
            ino: entry.node,
        })?;
        object.fs.readlink_node(object.stat.ino, out)
            .or_else(|| object.fs.readlink(object.subpath(), out))
    }

    /// Expand symlinks as namespace objects. Backends only expose link bytes;
    /// relative/absolute interpretation, `..`, mount crossing, and the loop
    /// limit all live here.
    fn resolve_symlinks(&mut self, path: &[u8], follow_final: bool) -> Option<Vec<u8>> {
        let _sample = crate::kernel::event_profile::FileIoScope::start(39, path.len());
        if path.contains(&0) {
            return None;
        }
        // Reuse one prefix instead of allocating each component and joining
        // all previous components again at every step. Only actual symlink
        // expansion replaces the pending buffer.
        let mut resolved = Vec::with_capacity(path.len());
        let mut pending = alloc::borrow::Cow::Borrowed(path);
        let mut cursor = 0;
        let mut links = 0;
        while let Some((begin, end)) = next_path_component(&pending, cursor) {
            cursor = end;
            let component = &pending[begin..end];
            if component == b".." {
                resolved.truncate(resolved.iter().rposition(|&byte| byte == b'/').unwrap_or(0));
                continue;
            }
            let child = self.lookup_child(&resolved, component)?;
            let entry = match &child {
                ChildLookup::Cached(index) => self.dir_cache.get(resolved.as_slice())?.entries.get(*index)?,
                ChildLookup::Live(entry) => entry,
            };
            let is_final = next_path_component(&pending, end).is_none();
            if entry.is_symlink && (follow_final || !is_final) {
                links += 1;
                if links > 40 {
                    return None;
                }
                let parent_len = resolved.len();
                if !resolved.is_empty() {
                    resolved.push(b'/');
                }
                resolved.extend_from_slice(&entry.name[..entry.name_len]);
                let mut target = alloc::vec![0u8; DIR_PATH_MAX];
                let len = self.readlink_entry(&resolved, entry, &mut target)?;
                if len == 0 || len > target.len() || target[..len].contains(&0) {
                    return None;
                }
                resolved.truncate(parent_len);
                if target[..len].first() == Some(&b'/') {
                    resolved.clear();
                }
                target.truncate(len);
                if end < pending.len() {
                    target.push(b'/');
                    target.extend_from_slice(&pending[end..]);
                }
                pending = alloc::borrow::Cow::Owned(target);
                cursor = 0;
                continue;
            }
            if !resolved.is_empty() { resolved.push(b'/'); }
            resolved.extend_from_slice(&entry.name[..entry.name_len]);
        }
        Some(resolved)
    }

    fn resolve_parent_symlinks(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        let (parent, name) = split_parent_bytes(path)?;
        if name.is_empty() || name == b"." || name == b".." {
            return None;
        }
        let mut resolved = self.resolve_symlinks(parent, true)?;
        if !resolved.is_empty() {
            resolved.push(b'/');
        }
        resolved.extend_from_slice(name);
        Some(resolved)
    }

    /// Resolve the last path component from VFS-owned directory listings and,
    /// when the backend supplied a stable identity, open it without asking the
    /// backend to repeat name lookup.
    fn open_cached_node(&mut self, path: &[u8]) -> Option<(u8, Vnode, Vec<u8>)> {
        let (parent, name) = match path.iter().rposition(|byte| *byte == b'/') {
            Some(separator) => (&path[..separator], &path[separator + 1..]),
            None => (&b""[..], path),
        };
        if name.is_empty() {
            return None;
        }
        let entry = {
            self.cached_child(parent, name)?
        };
        // Resolution has already removed followed links. Directories are not
        // openable files; an unfollowed final link belongs to lstat/readlink.
        if entry.node == 0 || entry.is_dir || entry.is_symlink || entry.mode & 0o170000 == 0o140000 {
            return None;
        }
        let object = self.resolve_listed(path, ALIAS_DEPTH, entry.mount_idx, Stat {
            mtime: (entry.mtime != 0).then_some(entry.mtime),
            size: entry.size,
            mode: entry.mode,
            is_dir: entry.is_dir,
            is_symlink: entry.is_symlink,
            ino: entry.node,
        })?;
        let vnode = object.fs.open_node(entry.node)?;
        Some((entry.mount_idx, vnode, object.subpath().to_vec()))
    }

    fn dir_exists(&mut self, path: &[u8]) -> bool {
        let Some(path) = self.resolve_symlinks(path, true) else { return false };
        let path = path.as_slice();
        if let Some((parent, name)) = split_parent_bytes(path)
            && let Some(entry) = self.cached_child(parent, name)
        {
            return entry.is_dir;
        }
        self.resolve_object(path, ALIAS_DEPTH)
            .is_some_and(|object| object.stat.is_dir)
    }

    fn readlink(&mut self, path: &[u8], out: &mut [u8]) -> Option<usize> {
        let resolved = self.resolve_symlinks(path, false)?;
        let (parent, name) = split_parent_bytes(&resolved)?;
        let entry = self.cached_child(parent, name)?;
        if !entry.is_symlink {
            return None;
        }
        self.readlink_entry(&resolved, &entry, out)
    }

    fn stat(&mut self, path: &[u8], follow_final: bool) -> Option<Stat> {
        let resolved = self.resolve_symlinks(path, follow_final)?;
        self.stat_resolved(&resolved)
    }

    fn stat_with_ownership(&mut self, path: &[u8], follow_final: bool) -> Option<(Stat, Option<(u32, u32)>)> {
        let resolved = self.resolve_symlinks(path, follow_final)?;
        let stat = self.stat_resolved(&resolved)?;
        let owner = self.ownership_resolved(&resolved);
        Some((stat, owner))
    }

    fn stat_resolved(&mut self, path: &[u8]) -> Option<Stat> {
        let override_mode = self.modes.get(path).copied();
        if let Some((parent, name)) = split_parent_bytes(path)
            && let Some(entry) = self.cached_child(parent, name)
        {
            return Some(Stat {
                mtime: self.mtimes.get(path).copied().or_else(|| (entry.mtime != 0).then_some(entry.mtime)),
                size: entry.size,
                mode: override_mode.unwrap_or(u32::from(entry.mode)) as u16,
                is_dir: entry.is_dir,
                is_symlink: entry.is_symlink,
                ino: if entry.mode & 0o170000 == 0o140000 { entry.node }
                    else if entry.node != 0 { node_ino(entry.mount_idx, entry.node) } else { path_ino(path) },
            });
        }
        let object = self.resolve_object(path, ALIAS_DEPTH)?;
        let mut stat = object.stat;
        if stat.ino != 0 && stat.mode & 0o170000 != 0o140000 { stat.ino = node_ino(object.mount_idx, stat.ino); }
        if let Some(mode) = override_mode { stat.mode = mode as u16; }
        if stat.ino == 0 { stat.ino = path_ino(path); }
        if let Some(&mtime) = self.mtimes.get(path) { stat.mtime = Some(mtime); }
        Some(stat)
    }

    fn symlink(&mut self, target: &[u8], path: &[u8]) -> i32 {
        if target.is_empty() || path.is_empty() { return -2; }
        if target.contains(&0) || target.len() >= PATH_KEY_MAX { return -36; }
        let Some(resolved) = self.resolve_parent_symlinks(path) else { return -2 };
        let path = resolved.as_slice();
        if self.stat(path, false).is_some() { return -17; }
        let (midx, fs, subpath) = self.resolve_create_layer(path);
        if !self.may_write_parent(midx, &subpath) { return -13; }
        let result = fs.symlink(target, &subpath);
        if result >= 0 {
            if !self.claim(midx, &subpath) {
                fs.remove(&subpath);
                self.invalidate_path_cache(path, false);
                return -5;
            }
            self.invalidate_path_cache(path, false);
        }
        result
    }

    fn hard_link(&mut self, source: &[u8], destination: &[u8], follow: bool) -> i32 {
        let Some(source) = self.resolve_symlinks(source, follow) else { return -2 };
        let Some(object) = self.resolve_object(&source, ALIAS_DEPTH) else { return -2 };
        if object.stat.is_dir { return -1; }
        let Some(destination) = self.resolve_parent_symlinks(destination) else { return -2 };
        if self.resolve_object(&destination, ALIAS_DEPTH).is_some() { return -17; }
        let (mount, fs, path) = self.resolve_create_layer(&destination);
        if object.mount_idx != mount || !core::ptr::eq(object.fs, fs) { return -18; }
        if matches!(self.mounts[object.mount_idx as usize].access, WriteAccess::None) { return -30; }
        if matches!(self.mounts[mount as usize].access, WriteAccess::None) { return -30; }
        if !self.may_write_parent(mount, &path) { return -13; }
        if let WriteAccess::Granted(grant) = self.mounts[object.mount_idx as usize].access
            && !object.fs.meta(object.subpath()).is_some_and(|meta| grant.uid() == 0 || grant.uid() == meta.uid) { return -1; }
        let result = fs.hard_link(object.subpath(), &path);
        if result >= 0 { self.invalidate_path_cache(&destination, false); }
        result
    }

    fn link_count(&mut self, path: &[u8], follow: bool) -> u32 {
        let Some(path) = self.resolve_symlinks(path, follow) else { return 1 };
        if let Some((parent, name)) = split_parent_bytes(&path)
            && let Some(entry) = self.cached_child(parent, name) {
            return if entry.node == 0 { 1 } else { self.mount_fs(entry.mount_idx).link_count_node(entry.node).unwrap_or(1) };
        }
        self.resolve_object(&path, ALIAS_DEPTH).map_or(1, |object| object.fs.link_count(object.subpath()))
    }

    fn handle_link_count(&self, handle: i32) -> u32 {
        let Some(entry) = self.file_table.get(handle as usize).filter(|entry| entry.refcount != 0) else { return 1 };
        let fs = self.mount_fs(entry.mount_idx);
        fs.file_identity(entry.vnode.handle).and_then(|node| fs.link_count_node(node)).unwrap_or(1)
    }

    fn mkdir(&mut self, path: &[u8]) -> i32 {
        self.mkdir_options(path, None)
    }

    fn mkdir_options(&mut self, path: &[u8], mode: Option<u32>) -> i32 {
        if self.dir_exists(path) {
            return -17; // EEXIST
        }
        let resolved = match self.resolve_parent_symlinks(path) {
            Some(path) => path,
            None => return -2,
        };
        let path = resolved.as_slice();
        let (midx, fs, subpath) = self.resolve_create_layer(path);
        let subpath = subpath.as_slice();
        if !fs.supports_mkdir() { return -38; }
        if !self.may_write_parent(midx, subpath) { return -13; }
        let rc = match mode { Some(mode) => fs.mkdir_mode(subpath, mode), None => fs.mkdir(subpath) };
        if rc < 0 { return rc; }
        if !self.claim(midx, subpath) {
            fs.rmdir(subpath);
            self.invalidate_path_cache(path, true);
            return -5;
        }
        self.invalidate_path_cache(path, true);
        0
    }

    // ── open / create / read / write / seek ──────────────────────────────

    fn open_to_handle(&mut self, path: &[u8]) -> i32 {
        let resolved_path = match self.resolve_symlinks(path, true) {
            Some(path) => path,
            None => return -2,
        };
        let path = resolved_path.as_slice();
        let original_ino = split_parent_bytes(path)
            .and_then(|(parent, name)| self.cached_child(parent, name))
            .filter(|entry| entry.node != 0)
            .map_or_else(|| path_ino(path), |entry| node_ino(entry.mount_idx, entry.node));
        // Try each member of the group in priority order; first hit wins and
        // its mount_idx is recorded (a Replace group = the single backing fs).
        // Every open gets its OWN fid from `fs.open` — fids are never cached or
        // shared, so `close_handle` can `clunk` this fid at refcount 0 without
        // affecting any other open (see `close_handle`).
        // Carry the subpath out too: the write verdict must be taken against
        // the member that actually opened the file, not against whatever
        // `resolve_create_layer` would pick.
        let resolved = self.open_cached_node(path).or_else(|| {
            let object = self.resolve_object(path, ALIAS_DEPTH)?;
            if object.stat.is_dir || object.stat.is_symlink { return None; }
            let vnode = object.fs.open_node(object.stat.ino)
                .or_else(|| object.fs.open(object.subpath()))?;
            Some((object.mount_idx, vnode, object.subpath().to_vec()))
        });
        let (midx, vnode, sub) = match resolved {
            Some(x) => x,
            None => return -2,
        };

        let writable = self.may_write(midx, &sub);
        self.install_handle(path, original_ino, midx, vnode, writable)
    }

    fn create_to_handle(&mut self, path: &[u8]) -> i32 {
        self.create_to_handle_options(path, None)
    }

    fn create_to_handle_options(&mut self, path: &[u8], mode: Option<u32>) -> i32 {
        let resolved = self
            .resolve_symlinks(path, true)
            .or_else(|| self.resolve_parent_symlinks(path));
        let Some(resolved) = resolved else { return -2 };
        let path = resolved.as_slice();
        let original_ino = path_ino(path);
        // Truncation belongs to the visible object. Creating an invisible
        // lower-layer copy of a read-only boot file would lose the user's edit.
        let (midx, fs, subpath) = self.resolve_object(path, ALIAS_DEPTH)
            .map(|object| (object.mount_idx, object.fs, object.subpath))
            .unwrap_or_else(|| self.resolve_create_layer(path));
        let subpath = subpath.as_slice();
        if !fs.supports_create() { return -38; }
        // Did it already exist? Decides both which permission applies and
        // whether a successful create needs stamping as ours.
        let metadata = fs.meta(subpath);
        let existed = metadata.is_some();
        // Creating or truncating is a write: an existing object must itself
        // be ours, a new one needs write permission on its parent.
        let permitted = if existed {
            self.may_write(midx, subpath)
        } else {
            self.may_write_parent(midx, subpath)
        };
        if !permitted {
            return -13; // EACCES
        }
        // Opening a character device with O_TRUNC has no file contents to
        // discard. In particular, shell redirects to /dev/null must not run
        // regular-file invalidation: this backend has no file identity, so
        // refresh_written_file would evict every cached directory.
        if metadata.is_some_and(|meta| meta.mode & 0o170000 == 0o20000)
            && let Some(vnode) = fs.open(subpath)
        {
            if vnode.mode & 0o170000 == 0o20000 {
                return self.install_handle(path, original_ino, midx, vnode, true);
            }
            fs.clunk(vnode.handle);
        }
        if self.has_mapped_path(path) { return -16; }
        // A different hard-link name can still identify a mapped inode.
        if existed && let Some(vnode) = fs.open(subpath) {
            let identity = fs.file_identity(vnode.handle)
                .unwrap_or_else(|| self.backend_path_id(midx, path));
            let mapped = self.file_pages.range((midx, identity, 0)..=(midx, identity, u32::MAX))
                .any(|(_, page)| page.pinned());
            fs.clunk(vnode.handle);
            if mapped { return -16; }
            self.invalidate_cached_file((midx, identity));
        }
        let vnode = match mode.filter(|_| !existed) {
            Some(mode) => fs.create_mode(subpath, mode),
            None => fs.create(subpath),
        };
        if let Some(vnode) = vnode {
            if !existed && !self.claim(midx, subpath) {
                fs.clunk(vnode.handle);
                fs.remove(subpath);
                self.invalidate_path_cache(path, false);
                return -5;
            }
            self.invalidate_path_cache(path, false);
            let handle = self.install_handle(path, original_ino, midx, vnode, true);
            self.invalidate_file_pages(handle);
            let id = self.file_table[handle as usize].cache_id;
            for entry in &mut self.file_table {
                if entry.refcount != 0 && entry.mount_idx == midx && entry.cache_id == id {
                    entry.vnode.size = vnode.size;
                }
            }
            self.touch_handle(handle);
            self.refresh_written_file(handle);
            return handle;
        }

        -13
    }

    fn rmdir(&mut self, path: &[u8]) -> i32 {
        let Some(resolved) = self.resolve_symlinks(path, false) else { return -2 };
        let path = resolved.as_slice();
        let Some(object) = self.resolve_object(path, ALIAS_DEPTH) else { return -2 };
        let (midx, fs, subpath) = (object.mount_idx, object.fs, object.subpath());
        if !fs.supports_directory_mutation() { return -38; }
        if let Err(error) = self.check_remove(midx, subpath) { return error; }
        let rc = fs.rmdir(subpath);
        if rc >= 0 {
            self.modes.remove(path);
            self.mtimes.remove(path);
            self.dos_attributes.remove(path);
            self.invalidate_path_cache(path, true);
        }
        rc
    }

    fn rename(&mut self, old: &[u8], new: &[u8]) -> i32 {
        self.rename_inner(old, new, false)
    }

    fn rename_inner(&mut self, old: &[u8], new: &[u8], replace: bool) -> i32 {
        let Some(old_resolved) = self.resolve_symlinks(old, false) else { return -2 };
        let Some(new_resolved) = self.resolve_parent_symlinks(new) else { return -2 };
        let old = old_resolved.as_slice();
        let new = new_resolved.as_slice();
        let target = self.resolve_object(new, ALIAS_DEPTH);
        if target.is_some() && !replace { return -17; }
        let Some(object) = self.resolve_object(old, ALIAS_DEPTH) else { return -2 };
        let (old_idx, old_fs, old_sub) = (object.mount_idx, object.fs, object.subpath());
        if old == new { return 0; }
        let (new_idx, _new_fs, new_sub) = if let Some(target) = &target {
            (target.mount_idx, target.fs, target.subpath().to_vec())
        } else { self.resolve_create_layer(new) };
        let new_sub = new_sub.as_slice();
        if old_idx != new_idx { return -18; } // EXDEV
        if target.as_ref().is_some_and(|target| object.stat.ino != 0 && target.stat.ino == object.stat.ino) {
            return 0; // Two names of the same inode: POSIX rename is a no-op.
        }
        if object.stat.is_dir && new.strip_prefix(old).is_some_and(|tail| tail.starts_with(b"/")) {
            return -22;
        }
        if !old_fs.supports_directory_mutation() { return -38; }
        if let Err(error) = self.check_remove(old_idx, old_sub) { return error; }
        if !self.may_write_parent(new_idx, new_sub) { return -13; }
        if let Some(target) = &target {
            if let Err(error) = self.check_remove(new_idx, new_sub) { return error; }
            if object.stat.is_dir != target.stat.is_dir {
                return if object.stat.is_dir { -20 } else { -21 };
            }
            // Replacing live destination handles needs inode lifetime support.
            if self.has_mapped_path(new) || self.file_table.iter().any(|e| e.refcount != 0 && e.path == new) {
                return -16;
            }
            if target.stat.is_dir && self.readdir(new, 0).is_some() { return -39; }
        }
        // Mapped files retain their VFS identity until the last unmap.
        if self.has_mapped_path(old) { return -16; }
        // Inode-backed source bytes survive a rename. Path identities under
        // the moved name, and replaced destination identities, must retire.
        let mut retired = self.namespace_cache_keys(&object, true);
        if let Some(target) = &target { retired.extend(self.namespace_cache_keys(target, false)); }
        let rc = old_fs.rename(old_sub, new_sub);
        if rc < 0 { return rc; }
        for key in retired { self.invalidate_cached_file(key); }
        self.rekey_open_paths(old, new);
        self.modes.remove(new);
        self.mtimes.remove(new);
        self.dos_attributes.remove(new);
        if let Some(v) = self.modes.remove(old) { self.modes.insert(new.to_vec(), v); }
        if let Some(v) = self.mtimes.remove(old) { self.mtimes.insert(new.to_vec(), v); }
        if let Some(v) = self.dos_attributes.remove(old) { self.dos_attributes.insert(new.to_vec(), v); }
        self.invalidate_path_cache(old, true);
        self.invalidate_path_cache(new, true);
        0
    }

    fn rekey_open_paths(&mut self, old: &[u8], new: &[u8]) {
        for index in 0..self.file_table.len() {
            let e = &self.file_table[index];
            if e.refcount != 0 && e.path == old && new.len() <= PATH_KEY_MAX {
                let identity = self.mount_fs(e.mount_idx).file_identity(e.vnode.handle)
                    .unwrap_or_else(|| self.backend_path_id(e.mount_idx, new));
                self.file_table[index].cache_id = identity;
                self.file_table[index].path = new.to_vec();
            }
        }
    }

    fn path_exists(&mut self, path: &[u8]) -> bool {
        let Some(resolved) = self.resolve_symlinks(path, true) else { return false };
        let path = resolved.as_slice();
        if let Some((parent, name)) = split_parent_bytes(path)
            && self.cached_child(parent, name).is_some()
        {
            return true;
        }
        if path.is_empty() { return true; }
        self.resolve_object(path, ALIAS_DEPTH).is_some()
    }

    fn path_mode(&mut self, path: &[u8]) -> Option<(u32, bool)> {
        if !self.path_exists(path) { return None; }
        let resolved = self.resolve_symlinks(path, true)?;
        let path = resolved.as_slice();
        let is_dir = self.dir_exists(path);
        if let Some(&mode) = self.modes.get(path) { return Some((mode, is_dir)); }
        let object = self.resolve_object(path, ALIAS_DEPTH)?;
        if let Some(m) = object.fs.meta(object.subpath()) { return Some((m.mode, is_dir)); }
        if is_dir { return Some((0o555, true)); }
        Some((u32::from(object.stat.mode), false))
    }

    fn set_path_mode(&mut self, path: &[u8], mode: u32) -> i32 {
        if !self.path_exists(path) { return -2; }
        let Some(resolved) = self.resolve_symlinks(path, true) else { return -2 };
        let path = resolved.as_slice();
        if crate::kernel::net::local::has_nodes() {
            let (idx, key) = self.local_key(path);
            if crate::kernel::net::local::node(&key).is_some() {
                if !self.may_write_parent(idx, &key.1) { return -13; }
                crate::kernel::net::local::chmod(&key, mode as u16);
                self.invalidate_metadata_cache(path); return 0;
            }
        }
        let Some(object) = self.resolve_object(path, ALIAS_DEPTH) else { return -2 };
        let (midx, fs, subpath) = (object.mount_idx, object.fs, object.subpath());
        let metadata = fs.meta(subpath);
        // chmod is an ownership operation: an owner must be able to restore
        // write permission after making their own object read-only.
        match self.mounts[midx as usize].access {
            WriteAccess::None => return -13,
            WriteAccess::Granted(grant) if !metadata.as_ref()
                .is_some_and(|m| grant.uid() == 0 || grant.uid() == m.uid) => return -1,
            _ => {},
        }
        if let Some(m) = metadata
            && !fs.set_meta(subpath, m.uid, m.gid, mode) { return -13; }
        self.modes.insert(path.to_vec(), mode);
        for entry in &mut self.file_table {
            if entry.refcount != 0 && entry.path == path {
                entry.vnode.mode = (entry.vnode.mode & !0o7777) | (mode as u16 & 0o7777);
            }
        }
        self.invalidate_metadata_cache(path);
        0
    }

    fn handle_path(&self, handle: i32) -> Option<&[u8]> {
        let e = self.file_table.get(handle as usize)?;
        if e.refcount == 0 { return None; }
        Some(&e.path)
    }

    fn handle_object(&self, handle: i32) -> Option<ResolvedObject> {
        let entry = self.file_table.get(usize::try_from(handle).ok()?)?;
        if entry.refcount == 0 { return None; }
        self.resolve_listed(&entry.path, ALIAS_DEPTH, entry.mount_idx, Stat {
            mtime: None,
            size: entry.vnode.size, mode: entry.vnode.mode,
            is_dir: false, is_symlink: false, ino: 0,
        })
    }

    /// Apply pending dirty mappings and mtime on `close()` without issuing a
    /// blocking storage `fsync()` barrier (reserved for explicit `fsync`/`shutdown`).
    fn sync_close_metadata(&mut self, handle: i32) -> i32 {
        let status = self.flush_mappings(handle);
        if status < 0 { return status; }
        if self.file_table.get(handle as usize).is_some_and(|e| e.refcount != 0 && e.unlinked) { return 0; }
        let Some(object) = self.handle_object(handle) else { return -9 };
        let (fs, subpath) = (object.fs, object.subpath());
        if let Some(entry) = self.file_table.get(handle as usize)
            && entry.mtime_dirty
        {
            if let Some(&timestamp) = self.mtimes.get(&entry.path) {
                let _ = fs.set_mtime(subpath, timestamp);
            }
            self.file_table[handle as usize].mtime_dirty = false;
        }
        0
    }

    fn flush_handle(&mut self, handle: i32) -> i32 {
        let status = self.sync_close_metadata(handle);
        if status < 0 { return status; }
        if self.file_table.get(handle as usize).is_some_and(|e| e.refcount != 0 && e.unlinked) { return 0; }
        let Some(object) = self.handle_object(handle) else { return -9 };
        let (fs, subpath) = (object.fs, object.subpath());
        fs.flush(subpath)
    }

    fn touch_handle(&mut self, handle: i32) -> bool {
        let Some(timestamp) = crate::kernel::clock::rtc_unix_timestamp() else { return false };
        let Some(entry) = self.file_table.get_mut(handle as usize) else { return false };
        if entry.unlinked { return false; }
        entry.mtime_dirty = true;
        if self.mtimes.get(&entry.path) == Some(&timestamp) { return false; }
        self.mtimes.insert(entry.path.clone(), timestamp);
        true
    }

    fn handle_stat(&mut self, handle: i32) -> Option<(Stat, Option<(u32, u32)>)> {
        let entry = self.file_table.get(usize::try_from(handle).ok()?)
            .filter(|entry| entry.refcount != 0)?;
        let fs = self.mount_fs(entry.mount_idx);
        let identity = fs.file_identity(entry.vnode.handle);
        if let Some((mut stat, meta)) = identity.and_then(|node| fs.stat_node(node)) {
            // Inode facts follow the open object across unlink/rename. VFS
            // overrides still apply while this path names the same object.
            stat.ino = entry.ino;
            if !entry.unlinked {
                stat.mtime = self.mtimes.get(&entry.path).copied().or(stat.mtime);
                if let Some(&mode) = self.modes.get(&entry.path) { stat.mode = mode as u16; }
            }
            return Some((stat, Some((meta.uid, meta.gid))));
        }
        // Backends without native object metadata retain their path policy.
        let stat = Stat { mtime: self.handle_mtime(handle), size: entry.vnode.size,
            mode: entry.vnode.mode, ino: entry.ino, is_dir: false, is_symlink: false };
        let owner = if let Some(meta) = identity.and_then(|node| fs.meta_node(node)) {
            Some((meta.uid, meta.gid))
        } else {
            let path = entry.path.clone();
            self.ownership(&path, true)
        };
        Some((stat, owner))
    }

    fn handle_mtime(&self, handle: i32) -> Option<u32> {
        if self.file_table.get(handle as usize)?.unlinked { return None; }
        let path = self.handle_path(handle)?;
        if let Some(&t) = self.mtimes.get(path) { return Some(t); }
        let object = self.handle_object(handle)?;
        let (fs, subpath) = (object.fs, object.subpath());
        fs.mtime(subpath)
    }

    fn set_times(&mut self, path: &[u8], follow: bool, accessed: Option<u32>, modified: Option<u32>) -> i32 {
        let Some(path) = self.resolve_symlinks(path, follow) else { return -2 };
        let Some(object) = self.resolve_object(&path, ALIAS_DEPTH) else { return -2 };
        // Owners may restore archive timestamps after chmod removed write
        // permission. Timestamp changes do not write the file's contents.
        match self.mounts[object.mount_idx as usize].access {
            WriteAccess::None => return -30,
            WriteAccess::Granted(grant) if !object.fs.meta(object.subpath())
                .is_some_and(|m| grant.uid() == 0 || grant.uid() == m.uid) => return -1,
            _ => {},
        }
        let status = object.fs.set_times(object.subpath(), accessed, modified);
        if status < 0 { return status; }
        if let Some(value) = modified { self.mtimes.insert(path.clone(), value); }
        self.invalidate_metadata_cache(&path);
        0
    }

    fn set_handle_mtime(&mut self, handle: i32, mtime: u32) -> i32 {
        if self.file_table.get(handle as usize).is_some_and(|e| e.unlinked) { return -95; }
        let Some(path) = self.handle_path(handle).map(|p| p.to_vec()) else { return -9; };
        let Some(object) = self.handle_object(handle) else { return -9 };
        let (midx, fs, subpath) = (object.mount_idx, object.fs, object.subpath());
        if !self.may_write(midx, subpath) { return -13; }
        if !fs.set_mtime(subpath, mtime) && fs.meta(subpath).is_some() { return -13; }
        self.mtimes.insert(path.clone(), mtime);
        self.invalidate_metadata_cache(&path);
        0
    }

    fn delete(&mut self, path: &[u8]) -> i32 {
        let Some(resolved) = self.resolve_symlinks(path, false) else { return -2 };
        let path = resolved.as_slice();
        if crate::kernel::net::local::has_nodes() {
            let (idx, key) = self.local_key(path);
            if crate::kernel::net::local::node(&key).is_some() {
                if !self.may_write_parent(idx, &key.1) { return -13; }
                crate::kernel::net::local::unlink(&key);
                self.invalidate_path_cache(path, false); return 0;
            }
        }
        // Ask the backing filesystem (Tremove). Read-only backends reject it.
        let Some(object) = self.resolve_object(path, ALIAS_DEPTH) else { return -2 };
        let (midx, fs, subpath) = (object.mount_idx, object.fs, object.subpath());
        if let Err(error) = self.check_remove(midx, subpath) { return error; }
        if self.has_mapped_path(path) { return -16; }
        let retired = self.namespace_cache_keys(&object, false);
        let r = fs.remove(subpath);
        if r >= 0 {
            for key in retired { self.invalidate_cached_file(key); }
            let name_id = self.backend_path_id(midx, path);
            for index in 0..self.file_table.len() {
                let entry = &self.file_table[index];
                if entry.refcount != 0 && !entry.unlinked && entry.mount_idx == midx
                    && self.backend_path_id(midx, &entry.path) == name_id {
                    let entry = &mut self.file_table[index];
                    if entry.cache_path_based && let Some(identity) = fs.file_identity(entry.vnode.handle) {
                        entry.cache_id = identity;
                        entry.cache_path_based = false;
                    }
                    entry.unlinked = true;
                    entry.mtime_dirty = false;
                }
            }
            self.modes.remove(path);
            self.mtimes.remove(path);
            self.dos_attributes.remove(path);
            self.invalidate_path_cache(path, false);
        }
        r
    }

    fn read_by_handle(&mut self, handle: i32, buf: &mut [u8]) -> i32 {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return -9; }
        let h = handle as usize;
        if self.file_table[h].refcount == 0 { return -9; }

        let offset = self.file_table[h].offset;
        let n = self.cached_read(handle, offset, buf);
        if n > 0 && self.file_table[h].vnode.mode & 0o170000 != 0o20000 { self.file_table[h].offset += n as u32; }
        n
    }

    fn read_at_by_handle(&mut self, handle: i32, offset: u32, buf: &mut [u8]) -> i32 {
        self.cached_read(handle, offset, buf)
    }

    fn write_at_by_handle(&mut self, handle: i32, offset: u32, data: &[u8]) -> i32 {
        let Some(e) = self.file_table.get(handle as usize).filter(|e| e.refcount != 0) else { return -9; };
        if !e.writable { return -30; }
        let (mount_idx, fs_handle, ino, old_size) = (e.mount_idx, e.vnode.handle, e.cache_id, e.vnode.size);
        let n = self.mount_fs(mount_idx).write(fs_handle, offset, data);
        if self.file_table[handle as usize].vnode.mode & 0o170000 == 0o20000 { return n; }
        // Failed writes may still modify a prefix. Successful writes update
        // the same pages ordinary reads and guest mappings already use.
        if n < 0 { self.invalidate_file_pages(handle); }
        if n > 0 {
            let end = offset.saturating_add(n as u32);
            if end > old_size { self.zero_mapping_growth(handle, old_size, end); }
            self.mapped_write(handle, offset, &data[..n as usize]);
            if end > old_size {
                for e in &mut self.file_table {
                    if e.refcount != 0 && e.mount_idx == mount_idx && e.cache_id == ino {
                        e.vnode.size = e.vnode.size.max(end);
                    }
                }
            }
            let time_changed = self.touch_handle(handle);
            // Content pages are already coherent through mapped_write. A
            // fixed-size overwrite with the same observable timestamp does
            // not change directory metadata or any peer's cached file size.
            if end > old_size || time_changed { self.refresh_written_file(handle); }
        }
        n
    }

    fn write_by_handle(&mut self, handle: i32, data: &[u8]) -> i32 {
        let Some(e) = self.file_table.get(handle as usize).filter(|e| e.refcount != 0) else { return -9; };
        // Size selection and write run under the same VFS lock. Other open
        // descriptions of this inode have their size refreshed by writes.
        let offset = if e.append { e.vnode.size } else { e.offset };
        let n = self.write_at_by_handle(handle, offset, data);
        if n > 0 && self.file_table[handle as usize].vnode.mode & 0o170000 != 0o20000 {
            self.file_table[handle as usize].offset = offset + n as u32;
        }
        n
    }

    /// Atomically reserve `[eof, eof + total)` for a multi-chunk `O_APPEND`
    /// write so concurrent appenders never interleave across 4 KiB IPC chunks.
    fn reserve_append_by_handle(&mut self, handle: i32, total: u32) -> Option<u32> {
        let e = self.file_table.get(handle as usize).filter(|e| e.refcount != 0)?;
        if !e.writable || !e.append || e.vnode.mode & 0o170000 == 0o20000 {
            return None;
        }
        let start = e.vnode.size;
        let end = start.checked_add(total)?;
        if self.resize_by_handle(handle, end) < 0 {
            return None;
        }
        self.file_table[handle as usize].offset = end;
        Some(start)
    }

    fn resize_by_handle(&mut self, handle: i32, size: u32) -> i32 {
        let Some(entry) = self.file_table.get(handle as usize) else { return -9; };
        if entry.refcount == 0 { return -9; }
        if !entry.writable { return -30; }
        let (mount, fid, ino) = (entry.mount_idx, entry.vnode.handle, entry.cache_id);
        let old_size = entry.vnode.size;
        if size < old_size && self.file_is_mapped(handle) {
            return -16; // Mapped shrink needs SIGBUS support; never leave stale aliases.
        }
        self.invalidate_file_pages(handle);
        let result = self.mount_fs(mount).resize(fid, size);
        if result < 0 { return result; }
        if size > old_size {
            self.zero_mapping_growth(handle, old_size, size);
        }
        for entry in &mut self.file_table {
            if entry.refcount != 0 && entry.mount_idx == mount && entry.cache_id == ino {
                entry.vnode.size = size;
            }
        }
        self.touch_handle(handle);
        self.refresh_written_file(handle);
        0
    }

    fn seek64_by_handle(&mut self, handle: i32, offset: i64, whence: i32) -> i64 {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return -9; }
        let h = handle as usize;
        if self.file_table[h].refcount == 0 { return -9; }

        let entry = &self.file_table[h];
        if let Some(result) = self.mount_fs(entry.mount_idx).seek(entry.vnode.handle, offset, whence) {
            if result >= 0 { self.file_table[h].offset = result as u32; }
            return result;
        }

        let size = self.file_table[h].vnode.size;

        let cur = self.file_table[h].offset;
        let base = match whence {
            0 => 0,
            1 => i64::from(cur),
            2 => i64::from(size),
            _ => return -22,
        };
        let Some(new_offset) = base.checked_add(offset) else { return -22; };
        if new_offset < 0 { return -22; }
        let Ok(new_offset) = u32::try_from(new_offset) else { return -75; };
        self.file_table[h].offset = new_offset;
        i64::from(new_offset)
    }

    fn file_size_by_handle(&self, handle: i32) -> u32 {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return 0; }
        let e = &self.file_table[handle as usize];
        if e.refcount == 0 { return 0; }
        e.vnode.size
    }

    fn handle_writable(&self, handle: i32) -> bool {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return false; }
        let e = &self.file_table[handle as usize];
        if e.refcount == 0 { return false; }
        e.writable
    }

    fn configure_open(&mut self, handle: i32, access: OpenAccess, share: SharePolicy) -> i32 {
        let Some(entry) = self.file_table.get(handle as usize) else { return -9; };
        if entry.refcount == 0 { return -9; }
        let ino = entry.ino;
        let reads = |a: OpenAccess| !matches!(a, OpenAccess::Write);
        let writes = |a: OpenAccess| !matches!(a, OpenAccess::Read);
        let denied = |s: SharePolicy, a: OpenAccess| match s {
            SharePolicy::DenyAll => reads(a) || writes(a),
            SharePolicy::DenyWrite => writes(a),
            SharePolicy::DenyRead => reads(a),
            _ => false,
        };
        for (idx, other) in self.file_table.iter().enumerate() {
            if idx != handle as usize && other.refcount != 0 && other.ino == ino
                && (denied(other.share, access) || denied(share, other.access)) {
                return -13;
            }
        }
        self.file_table[handle as usize].access = access;
        self.file_table[handle as usize].share = share;
        0
    }

    fn flock(&mut self, handle: i32, operation: u32) -> i32 {
        let Some(entry) = self.file_table.get(handle as usize).filter(|e| e.refcount != 0) else { return -9 };
        let mode = (operation & !4) as u8;
        if operation & !15 != 0 || !matches!(mode, 1 | 2 | 8) { return -22; }
        let ino = entry.ino;
        let mount = entry.mount_idx;
        // Conversions release the old lock before competing for the new one.
        self.file_table[handle as usize].flock = 0;
        if mode == 8 { return 0; }
        if self.file_table.iter().enumerate().any(|(i, e)| i != handle as usize
            && e.refcount != 0 && e.ino == ino && e.mount_idx == mount
            && e.flock != 0 && (mode == 2 || e.flock == 2)) { return -11; }
        self.file_table[handle as usize].flock = mode;
        0
    }

    fn lock_range(&mut self, handle: i32, unlock: bool, start: u32, len: u32) -> i32 {
        let Some(entry) = self.file_table.get(handle as usize) else { return -9; };
        if entry.refcount == 0 { return -9; }
        let ino = entry.ino;
        if unlock {
            if let Some(i) = self.locks.iter().position(|l| l.owner == handle && l.start == start && l.len == len) {
                self.locks.remove(i);
                return 0;
            }
            return -33;
        }
        let end = start.saturating_add(len);
        if self.locks.iter().any(|l| l.ino == ino && l.owner != handle
            && start < l.start.saturating_add(l.len) && l.start < end) {
            return -33;
        }
        self.locks.push(FileLock { ino, owner: handle, start, len });
        0
    }

    fn file_ino_by_handle(&self, handle: i32) -> u64 {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return 0; }
        let e = &self.file_table[handle as usize];
        if e.refcount == 0 { return 0; }
        e.ino
    }

    fn file_mode_by_handle(&self, handle: i32) -> u16 {
        if handle < 0 || (handle as usize) >= self.file_table.len() { return 0; }
        let e = &self.file_table[handle as usize];
        if e.refcount == 0 { return 0; }
        e.vnode.mode
    }
}

// `Vfs` holds `&'static dyn Filesystem`, and some backends are not thread-safe
// in isolation (the portable ext4 wrapper uses `RefCell`). This `Send` is
// nonetheless sound — and SMP-correct, not a
// single-core assumption — because *every* filesystem access goes through
// `&mut self` while the VFS `spin::Mutex` is held, so no filesystem (and no
// `Rc` refcount) is ever touched by two cores at once. The lock serializes all
// FS use; this is the one `unsafe` the locking model earns, in place of the 22
// scattered `static mut` accesses it replaced.
unsafe impl Send for Vfs {}

static VFS: Mutex<Vfs> = Mutex::new(Vfs::new());

/// Drain open files, unmount filesystems, and flush block-device write caches.
pub fn shutdown_all() -> i32 {
    VFS.lock().shutdown_all()
}

// ============================================================================
// Pure helpers (no VFS state)
// ============================================================================

/// Case-insensitive comparison of two byte slices
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Does mount `prefix` match `path`? Returns the index in `path` where the
/// subpath (path-after-prefix) begins, or `None`. The empty prefix (root)
/// matches everything at 0; a path equal to a prefix sans its trailing `/`
/// (e.g. `path="boot"` vs `prefix="boot/"`) matches with an empty subpath.
fn match_prefix(prefix: &[u8], path: &[u8]) -> Option<usize> {
    let plen = prefix.len();
    if prefix.is_empty() {
        Some(0)
    } else if path.len() >= plen && eq_ignore_case(&path[..plen], prefix) {
        Some(plen)
    } else if prefix.last() == Some(&b'/')
        && path.len() == plen - 1
        && eq_ignore_case(path, &prefix[..plen - 1])
    {
        Some(path.len())
    } else {
        None
    }
}

fn alloc_fd(fds: &[FdKind; MAX_FDS]) -> Option<usize> {
    (FIRST_FD..crate::kernel::thread::MAX_DOS_FDS).find(|&fd| fds[fd].is_none())
}

/// Extract VFS handle from an FdKind, or return -9 (EBADF).
// Accepts fd 0-2 too: DOS AH=46h can redirect a std handle to a VFS file, and
// reads/writes on it must reach that file. Non-Vfs kinds still Err below.
fn vfs_handle(fds: &[FdKind; MAX_FDS], fd: i32) -> Result<i32, i32> {
    if fd < 0 || fd >= MAX_FDS as i32 { return Err(-9); }
    match fds[fd as usize] {
        FdKind::Vfs(idx) => Ok(idx),
        _ => Err(-9),
    }
}

/// Claim an exact name for union merging. The first (highest) layer wins.
fn claim_visible_name(
    names: &mut BTreeMap<Vec<u8>, usize>,
    name: &[u8],
    index: usize,
) -> bool {
    if names.contains_key(name) { return false; }
    names.insert(name.to_vec(), index);
    true
}

fn clone_dir_entry(e: &DirEntry) -> DirEntry {
    DirEntry {
        name: e.name.clone(),
        name_len: e.name_len,
        short_name: e.short_name,
        size: e.size,
        is_dir: e.is_dir,
        is_symlink: e.is_symlink,
        mode: e.mode,
        dos_attributes: e.dos_attributes,
        mtime: e.mtime,
        node: e.node,
        mount_idx: e.mount_idx,
    }
}

fn next_path_component(path: &[u8], mut cursor: usize) -> Option<(usize, usize)> {
    loop {
        while path.get(cursor) == Some(&b'/') { cursor += 1; }
        if cursor == path.len() { return None; }
        let begin = cursor;
        while path.get(cursor).is_some_and(|&byte| byte != b'/') { cursor += 1; }
        if &path[begin..cursor] != b"." { return Some((begin, cursor)); }
    }
}

fn split_parent_bytes(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.is_empty() {
        return None;
    }
    Some(match path.iter().rposition(|byte| *byte == b'/') {
        Some(separator) => (&path[..separator], &path[separator + 1..]),
        None => (&b""[..], path),
    })
}

/// Return the next directory component leading from `dir` to a mount point.
/// Ancestors must be visible even when the backing root lacks those directories.
fn mount_child_in_dir<'a>(prefix: &'a [u8], dir: &[u8]) -> Option<&'a [u8]> {
    let prefix = prefix.strip_suffix(b"/").unwrap_or(prefix);
    let dir = dir.strip_suffix(b"/").unwrap_or(dir);
    let rest = if dir.is_empty() {
        prefix
    } else {
        if prefix.len() <= dir.len() || !eq_ignore_case(&prefix[..dir.len()], dir)
            || prefix[dir.len()] != b'/' { return None; }
        &prefix[dir.len() + 1..]
    };
    let name = rest.split(|byte| *byte == b'/').next()?;
    (!name.is_empty()).then_some(name)
}

// ============================================================================
// Public API — thin locking wrappers + lock-free orchestrators.
// Called by syscalls.rs and vm86.rs.
// ============================================================================

/// Mount a filesystem at a prefix (single-winner). Empty prefix = root.
/// Replaces any binding already at that exact prefix.
pub fn mount(prefix: &'static [u8], fs: &'static dyn Filesystem) {
    VFS.lock().mount(prefix, fs);
}

/// Whether this exact mount exists (a directory with the same name is not enough).
pub(crate) fn is_mounted(prefix: &[u8]) -> bool {
    VFS.lock().mounts.iter().any(|binding| binding.prefix == prefix)
}

pub(crate) fn hide_mount(prefix: &[u8]) {
    let mut vfs = VFS.lock();
    if let Some(binding) = vfs.mounts.iter_mut().find(|b| b.prefix == prefix) {
        binding.listed = false;
        vfs.invalidate_dir_cache();
    }
}

/// Resolve mount aliases without accessing disk contents while painting.
pub(crate) fn mount_description(prefix: &[u8]) -> Option<(&'static str, &'static str)> {
    let vfs = VFS.lock();
    let mut description = None;
    vfs.visit_layers(prefix, ALIAS_DEPTH, &mut |index, fs, _| {
        let access = match vfs.mounts[index as usize].access {
            WriteAccess::None => "ro",
            WriteAccess::Granted(_) => "rw (grant)",
            WriteAccess::Delegated => "writable",
        };
        description = Some((fs.format_name(), access));
        true
    });
    description
}

/// Explicitly deny mutations on a secondary filesystem. Ordinary mounts
/// delegate access to the backend; they do not themselves imply read-only.
pub(crate) fn mount_readonly(prefix: &'static [u8], fs: &'static dyn Filesystem) {
    let mut v = VFS.lock();
    v.mount(prefix, fs);
    if let Some(binding) = v.mounts.iter_mut().find(|binding| binding.prefix == prefix) {
        binding.access = WriteAccess::None;
    }
}

/// Mount `fs` and give it a write grant derived from the user owning `home`
/// (a path within the new mount). Failure to derive the grant makes this
/// mount read-only. Filesystems without ownership use a delegated mount.
pub fn mount_writable(prefix: &'static [u8], fs: &'static dyn Filesystem, home: &[u8]) {
    let mut v = VFS.lock();
    v.mount(prefix, fs);
    let access = match crate::kernel::fs::grant::Grant::from_home(fs, home) {
        Some(g) => WriteAccess::Granted(g),
        // Unreadable identity ⇒ no grant at all, rather than a guessed uid.
        None => WriteAccess::None,
    };
    if let Some(b) = v.mounts.iter_mut().find(|b| b.prefix == prefix) {
        b.access = access;
    }
}

/// Union-mount a filesystem at a prefix: stack it on top of whatever is there
/// (Plan 9 MBEFORE). Lookups try it first; `readdir` merges the layers.
pub fn mount_union(prefix: &'static [u8], fs: &'static dyn Filesystem) {
    VFS.lock().mount_union(prefix, fs);
}

pub(crate) fn mount_union_readonly(prefix: &'static [u8], fs: &'static dyn Filesystem) {
    let mut vfs = VFS.lock();
    vfs.mount_union(prefix, fs);
    vfs.mounts.last_mut().unwrap().access = WriteAccess::None;
}

/// Bind: make the subtree at `src_prefix` also appear at `prefix` (a path
/// redirect, no backing fs of its own). `Replace` = single-winner at `prefix`;
/// pass a union bind to stack it over an existing mount there.
pub fn bind(prefix: &'static [u8], src_prefix: &'static [u8]) {
    VFS.lock().bind(prefix, src_prefix, MountMode::Replace);
}

/// Union-bind: like [`bind`] but stacked on top (Plan 9 MBEFORE) so both the
/// bound subtree and whatever was already at `prefix` compose there.
pub fn bind_union(prefix: &'static [u8], src_prefix: &'static [u8]) {
    VFS.lock().bind(prefix, src_prefix, MountMode::Union);
}

/// Open a file by absolute VFS path. Returns fd (>= 3) or negative error.
/// Exact, case-sensitive name lookup. (Orchestrator: no lock held across the
/// `open_to_handle` / `close_vfs_handle` wrapper calls.)
#[inline(never)]
pub fn open(path: &[u8], fds: &mut [FdKind; MAX_FDS]) -> i32 {
    let handle = open_to_handle(path);
    if handle < 0 { return handle; }
    let fd = match alloc_fd(fds) {
        Some(f) => f,
        None => { close_vfs_handle(handle); return -24; }
    };
    fds[fd] = FdKind::Vfs(handle);
    fd as i32
}

/// Read from an open file descriptor. Returns bytes read or negative error.
#[inline(never)]
pub fn read(fd: i32, buf: &mut [u8], fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => read_by_handle(handle, buf),
        Err(e) => e,
    }
}

/// Read entire file contents via fd into a kernel buffer (ignores current offset).
pub fn read_raw(fd: i32, buf: &mut [u8], fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => read_by_handle(handle, buf),
        Err(e) => e,
    }
}

/// Close a file descriptor.
#[inline(never)]
pub fn close(fd: i32, fds: &mut [FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => {
            fds[fd as usize] = FdKind::None;
            close_vfs_handle(handle)
        }
        Err(e) => e,
    }
}

/// Create or truncate a file by absolute VFS path.
#[inline(never)]
pub fn create(path: &[u8], fds: &mut [FdKind; MAX_FDS]) -> i32 {
    let handle = create_to_handle(path);
    if handle < 0 { return handle; }
    let fd = match alloc_fd(fds) {
        Some(f) => f,
        None => { close_vfs_handle(handle); return -24; }
    };
    fds[fd] = FdKind::Vfs(handle);
    fd as i32
}

/// Create or truncate a file on the filesystem mounted at its path.
#[inline(never)]
pub fn create_to_handle(path: &[u8]) -> i32 {
    VFS.lock().create_to_handle(path)
}

pub fn create_to_handle_mode(path: &[u8], mode: u32) -> i32 {
    VFS.lock().create_to_handle_options(path, Some(mode))
}

/// Create a directory on the filesystem mounted at its path.
#[inline(never)]
pub fn mkdir(path: &[u8]) -> i32 {
    VFS.lock().mkdir(path)
}
/// Linux creation permissions, persisted before another syscall can observe it.
pub fn mkdir_mode(path: &[u8], mode: u32) -> i32 {
    let mut vfs = VFS.lock();
    let rc = vfs.mkdir_options(path, Some(mode));
    if rc < 0 { return rc; }
    let rc = vfs.set_path_mode(path, mode);
    if rc < 0 { vfs.rmdir(path); }
    rc
}

#[inline(never)]
pub fn rmdir(path: &[u8]) -> i32 { VFS.lock().rmdir(path) }
#[inline(never)]
/// Return the namespace path of the object after following symbolic links.
pub fn canonical_path(path: &[u8]) -> Option<Vec<u8>> { VFS.lock().resolve_symlinks(path, true) }

/// Resolve ordinary ASCII case-insensitive names without changing POSIX lookup
/// semantics or returning a symlink's target spelling.
pub fn resolve_case_path(path: &[u8]) -> Option<Vec<u8>> { VFS.lock().resolve_case_path(path) }
pub fn rename(old: &[u8], new: &[u8]) -> i32 { VFS.lock().rename(old, new) }
/// POSIX replacement, performed atomically by the backing filesystem.
pub fn rename_replace(old: &[u8], new: &[u8]) -> i32 { VFS.lock().rename_inner(old, new, true) }
pub fn symlink(target: &[u8], path: &[u8]) -> i32 { VFS.lock().symlink(target, path) }

pub fn hard_link(source: &[u8], destination: &[u8], follow: bool) -> i32 { VFS.lock().hard_link(source, destination, follow) }
pub fn link_count(path: &[u8], follow: bool) -> u32 { VFS.lock().link_count(path, follow) }
pub fn handle_link_count(handle: i32) -> u32 { VFS.lock().handle_link_count(handle) }
#[inline(never)]
pub fn path_exists(path: &[u8]) -> bool { VFS.lock().path_exists(path) }
#[inline(never)]
pub fn path_mode(path: &[u8]) -> Option<(u32, bool)> { VFS.lock().path_mode(path) }
#[inline(never)]
pub fn set_path_mode(path: &[u8], mode: u32) -> i32 { VFS.lock().set_path_mode(path, mode) }
pub fn set_handle_mode(handle: i32, mode: u32) -> i32 {
    let mut vfs = VFS.lock();
    if vfs.file_table.get(handle as usize).is_some_and(|e| e.unlinked) { return -95; }
    let Some(path) = vfs.handle_path(handle).map(|p| p.to_vec()) else { return -9 };
    vfs.set_path_mode(&path, mode)
}


/// DOS attributes are session metadata until backends offer a setter. They
/// never rewrite Unix owner/mode permissions (the independent write grant).
pub fn dos_attributes(path: &[u8]) -> Option<u8> {
    let mut v = VFS.lock();
    let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or_default();
    let path = v.resolve_symlinks(path, true)?;
    if let Some(&attributes) = v.dos_attributes.get(&path) { return Some(attributes); }
    let (mode, is_dir) = v.path_mode(&path)?;
    let object = v.resolve_object(&path, ALIAS_DEPTH)?;
    let (fs, subpath) = (object.fs, object.subpath());
    Some(fs.dos_attributes(subpath).unwrap_or_else(|| default_dos_attributes(name, mode, is_dir)))
}

fn default_dos_attributes(name: &[u8], mode: u32, is_dir: bool) -> u8 {
    let hidden = crate::kernel::linux::environment::uses_host_paths()
        && name.starts_with(b".") && !matches!(name, b"." | b"..");
    (if is_dir { 0x10 } else { 0x20 }) | u8::from(mode & 0o222 == 0) | (u8::from(hidden) << 1)
}

pub fn set_dos_attributes(path: &[u8], attributes: u8) -> i32 {
    if attributes & !0x37 != 0 { return -22; }
    let mut v = VFS.lock();
    let Some(path) = v.resolve_symlinks(path, true) else { return -2 };
    let Some(object) = v.resolve_object(&path, ALIAS_DEPTH) else { return -2 };
    let (midx, subpath) = (object.mount_idx, object.subpath());
    if !v.may_write(midx, subpath) { return -13; }
    let Some((_, is_dir)) = v.path_mode(&path) else { return -2 };
    v.dos_attributes.insert(path, (attributes & 0x27) | if is_dir { 0x10 } else { 0 });
    v.invalidate_dir_cache();
    0
}

pub fn fd_dos_attributes(fd: i32, fds: &[FdKind; MAX_FDS]) -> Option<u8> {
    let handle = vfs_handle(fds, fd).ok()?;
    let path = VFS.lock().handle_path(handle)?.to_vec();
    dos_attributes(&path)
}

#[inline(never)]
pub fn flush(fd: i32, fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => sync_by_handle(handle),
        Err(e) => e,
    }
}

#[inline(never)]
pub fn handle_mtime(fd: i32, fds: &[FdKind; MAX_FDS]) -> Option<u32> {
    vfs_handle(fds, fd).ok().and_then(|h| VFS.lock().handle_mtime(h))
}

/// Metadata for a live process file descriptor, without a second path lookup.
pub fn fd_info(fd: i32, fds: &[FdKind; MAX_FDS]) -> Option<(Stat, u32)> {
    let handle = vfs_handle(fds, fd).ok()?;
    let v = VFS.lock();
    let entry = v.file_table.get(handle as usize)?;
    if entry.refcount == 0 { return None; }
    let mtime = v.handle_mtime(handle);
    Some((Stat { mtime, size: entry.vnode.size, mode: v.file_mode_by_handle(handle),
        is_dir: false, is_symlink: false, ino: entry.ino }, mtime.unwrap_or(0)))
}

#[inline(never)]
pub fn set_handle_mtime(fd: i32, mtime: u32, fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => VFS.lock().set_handle_mtime(handle, mtime),
        Err(e) => e,
    }
}

/// Write to an open file descriptor.
#[inline(never)]
pub fn write<A: crate::Core>(machine: &mut A, fd: i32, data: &[u8], fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => write_by_handle(machine, handle, data),
        Err(e) => e,
    }
}

/// Delete a file by absolute VFS path.
#[inline(never)]
pub fn delete(path: &[u8]) -> i32 {
    VFS.lock().delete(path)
}

/// Get the size of an open file descriptor.
#[inline(never)]
pub fn file_size(fd: i32, fds: &[FdKind; MAX_FDS]) -> u32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => file_size_by_handle(handle),
        Err(_) => 0,
    }
}

/// May this open fd be written? (The verdict was decided at open/create time
/// while the path was in hand — see `FileEntry::writable`.) Lets DOS open
/// honor the requested access mode: a write-mode open of something not ours
/// must fail up front with "access denied", where programs actually check,
/// instead of surfacing per-write errors most of them ignore.
#[inline(never)]
pub fn fd_writable(fd: i32, fds: &[FdKind; MAX_FDS]) -> bool {
    match vfs_handle(fds, fd) {
        Ok(handle) => VFS.lock().handle_writable(handle),
        Err(_) => false,
    }
}

#[inline(never)]
pub fn configure_open(
    fd: i32,
    access: OpenAccess,
    share: SharePolicy,
    fds: &[FdKind; MAX_FDS],
) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => VFS.lock().configure_open(handle, access, share),
        Err(e) => e,
    }
}

#[inline(never)]
pub fn lock_range(fd: i32, unlock: bool, start: u32, len: u32, fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => VFS.lock().lock_range(handle, unlock, start, len),
        Err(e) => e,
    }
}

/// Seek on an open file descriptor. whence: 0=SET, 1=CUR, 2=END
#[inline(never)]
pub fn seek(fd: i32, offset: i32, whence: i32, fds: &[FdKind; MAX_FDS]) -> i32 {
    match vfs_handle(fds, fd) {
        Ok(handle) => seek_by_handle(handle, offset, whence),
        Err(e) => e,
    }
}

/// Enumerate directory entries at index. Uses a single-pass cache.
pub fn readdir(dir: &[u8], index: usize) -> Option<DirEntry> {
    let mut vfs = VFS.lock();
    let resolved = vfs.resolve_symlinks(dir, true)?;
    vfs.readdir(&resolved, index)
}

/// Visit borrowed cached entries under one VFS lock and one directory lookup.
/// A rejected entry remains at the returned cursor. The visitor must not
/// re-enter VFS; copying a dirent to the caller does not need another lookup.
pub fn visit_directory(dir: &[u8], index: usize,
    visit: impl FnMut(usize, &DirEntry) -> bool) -> usize
{
    VFS.lock().visit_directory(dir, index, visit)
}

/// Namespace/metadata generation used by personality-level directory caches.
pub fn directory_generation() -> u64 {
    VFS.lock().dir_generation
}

/// A mounted proxy changed the directory tree it serves without changing the
/// mount table itself (for example CD insertion/ejection).
pub fn mounted_media_changed() {
    VFS.lock().invalidate_dir_cache();
}

/// Check if a directory exists on a mounted filesystem.
pub fn dir_exists(path: &[u8]) -> bool {
    VFS.lock().dir_exists(path)
}

/// Read a symbolic-link target without following the final path component.
pub fn readlink(path: &[u8], out: &mut [u8]) -> Option<usize> {
    VFS.lock().readlink(path, out)
}

/// Backing ownership after namespace and symlink resolution. Filesystems
/// without ownership (and kernel-local socket nodes) return None.
pub fn ownership(path: &[u8], follow_final: bool) -> Option<(u32, u32)> {
    VFS.lock().ownership(path, follow_final)
}

/// A single metadata snapshot for an open VFS file description.
pub fn handle_stat(handle: i32) -> Option<(Stat, Option<(u32, u32)>)> {
    VFS.lock().handle_stat(handle)
}

pub fn handle_ownership(handle: i32) -> Option<(u32, u32)> {
    let vfs = &mut *VFS.lock();
    let entry = vfs.file_table.get(handle as usize).filter(|e| e.refcount != 0)?;
    let fs = vfs.mount_fs(entry.mount_idx);
    if let Some(identity) = fs.file_identity(entry.vnode.handle)
        && let Some(meta) = fs.meta_node(identity)
    {
        return Some((meta.uid, meta.gid));
    }
    let path = entry.path.clone();
    vfs.ownership(&path, true)
}

/// Fetch path metadata with either stat (follow final link) or lstat
/// semantics in one backing-filesystem lookup.
pub enum LocalSocketError { Namespace(i32), Transport(crate::kernel::net::Error) }

pub fn bind_local_socket(handle: i32, path: &[u8], name: Vec<u8>, mode: u16) -> Result<i32, LocalSocketError> {
    let mut vfs = VFS.lock();
    let path = vfs.resolve_parent_symlinks(path).ok_or(LocalSocketError::Namespace(-2))?;
    if vfs.stat(&path, false).is_some() { return Err(LocalSocketError::Namespace(-98)); }
    let (idx, key) = vfs.local_key(&path);
    if !vfs.may_write_parent(idx, &key.1) { return Err(LocalSocketError::Namespace(-13)); }
    let result = crate::kernel::net::local::bind(handle, key, name, mode).map_err(LocalSocketError::Transport);
    if crate::kernel::startup::trace_enabled() {
        crate::compact_dbg_println!("[UNIX BIND] handle={} path={} ok={}", handle, core::str::from_utf8(&path).unwrap_or("?"), result.is_ok());
    }
    if result.is_ok() { vfs.invalidate_path_cache(&path, false); }
    result
}

pub fn connect_local_socket(handle: i32, path: &[u8], credentials: crate::kernel::net::local::Credentials) -> Result<i32, LocalSocketError> {
    let mut vfs = VFS.lock();
    let path = vfs.resolve_symlinks(path, true).ok_or(LocalSocketError::Namespace(-2))?;
    let (_, key) = vfs.local_key(&path);
    let result = crate::kernel::net::local::connect(handle, &key, credentials).map_err(LocalSocketError::Transport);
    if crate::kernel::startup::trace_enabled() {
        crate::compact_dbg_println!("[UNIX CONNECT] pid={} handle={} path={} ok={}", credentials.pid, handle, core::str::from_utf8(&path).unwrap_or("?"), result.is_ok());
    }
    result
}

pub fn statfs(path: &[u8]) -> Result<FsStats, i32> {
    let mut vfs = VFS.lock();
    let path = vfs.resolve_symlinks(path, true).ok_or(-2)?;
    let object = vfs.resolve_object(&path, ALIAS_DEPTH).ok_or(-2)?;
    filesystem_stats(&vfs, object.mount_idx)
}

pub fn fstatfs(handle: i32) -> Result<FsStats, i32> {
    let vfs = VFS.lock();
    let entry = vfs.file_table.get(usize::try_from(handle).map_err(|_| -9)?).filter(|e| e.refcount != 0).ok_or(-9)?;
    filesystem_stats(&vfs, entry.mount_idx)
}

fn filesystem_stats(vfs: &Vfs, mount: u8) -> Result<FsStats, i32> {
    let mut stats = vfs.mount_fs(mount).statfs()?;
    stats.flags |= 0x20; // ST_VALID
    if matches!(vfs.mounts[mount as usize].access, WriteAccess::None) { stats.flags |= 1; }
    Ok(stats)
}

pub fn stat(path: &[u8], follow_final: bool) -> Option<Stat> {
    VFS.lock().stat(path, follow_final)
}

/// One namespace traversal and lock for both stat fields and ownership.
pub fn stat_with_ownership(path: &[u8], follow_final: bool) -> Option<(Stat, Option<(u32, u32)>)> {
    VFS.lock().stat_with_ownership(path, follow_final)
}


/// If `parent/<name>` (case-insensitive) is a mount point, return its directory
/// component (so a VFS mount is traversable by DFS's component walk).
pub fn mount_child(parent: &[u8], name: &[u8]) -> Option<&'static [u8]> {
    VFS.lock().mount_child(parent, name)
}

// ── Directory handles (Linux `FdKind::Dir`) ─────────────────────────────────
//
// An opendir'd fd must remember WHICH directory it names: getdents64 reads the
// path back through this table. (Listing the thread's cwd instead was a
// busybox-era shortcut — busybox only ever opendir'd "." — that broke
// `ls /path` from real coreutils.) The table grows as needed; fork/dup add a
// reference, and close releases the path and reusable slot at zero.

pub const DIR_PATH_MAX: usize = PATH_KEY_MAX;

struct DirHandle {
    path: Vec<u8>,
    refcount: u32,
}

// Directory handles are shared across processes. Per-process descriptor
// limits already bound opens; a second fixed global limit rejected valid fds.
static DIR_TABLE: Mutex<Vec<DirHandle>> = Mutex::new(Vec::new());

/// Allocate a stable directory identity; freed slots are reused.
pub fn open_dir_handle(path: &[u8]) -> i32 {
    if path.len() > DIR_PATH_MAX { return -36; }
    let mut table = DIR_TABLE.lock();
    let index = table.iter().position(|entry| entry.refcount == 0).unwrap_or(table.len());
    if index >= i32::MAX as usize { return -24; }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(path.len()).is_err() { return -12; }
    bytes.extend_from_slice(path);
    let entry = DirHandle { path: bytes, refcount: 1 };
    if index == table.len() {
        if table.try_reserve(1).is_err() { return -12; }
        table.push(entry);
    } else {
        table[index] = entry;
    }
    index as i32
}

/// Copy a live handle's path. Root is Some(0), unlike an invalid handle.
pub fn dir_handle_path(idx: i32, buf: &mut [u8; DIR_PATH_MAX]) -> Option<usize> {
    let table = DIR_TABLE.lock();
    let entry = table.get(idx as usize).filter(|entry| entry.refcount != 0)?;
    buf[..entry.path.len()].copy_from_slice(&entry.path);
    Some(entry.path.len())
}

/// Increment a directory identity's refcount (fork/dup).
pub fn add_dir_ref(idx: i32) {
    if let Some(entry) = DIR_TABLE.lock().get_mut(idx as usize)
        && entry.refcount != 0 {
        entry.refcount += 1;
    }
}

/// Release storage when the last reference closes, retaining the reusable slot.
pub fn close_dir_handle(idx: i32) {
    if let Some(entry) = DIR_TABLE.lock().get_mut(idx as usize) {
        entry.refcount = entry.refcount.saturating_sub(1);
        if entry.refcount == 0 { entry.path = Vec::new(); }
    }
}

/// Decrement refcount for a VFS file table entry (Linux FdKind::Vfs close).
pub fn close_vfs_handle(idx: i32) -> i32 {
    VFS.lock().close_handle(idx)
}

/// Increment refcount for a VFS file table entry (Linux fork/dup).
pub fn add_vfs_ref(idx: i32) {
    VFS.lock().add_ref(idx);
}

/// Open a file and return the VFS file table index (not an fd slot).
/// Used by Linux syscalls that manage their own FdKind table.
pub fn open_to_handle(path: &[u8]) -> i32 {
    VFS.lock().open_to_handle(path)
}

/// Read from a VFS file table entry by handle index.
pub struct FileIo {
    handle: i32,
}

impl FileIo {
    pub fn read(&mut self, bytes: &mut [u8]) -> i32 {
        read_once(self.handle, bytes)
    }
    pub fn write(&mut self, bytes: &[u8]) -> i32 {
        VFS.lock().write_by_handle(self.handle, bytes)
    }
    fn seek(&mut self, offset: i64, whence: i32) -> i64 {
        VFS.lock().seek64_by_handle(self.handle, offset, whence)
    }
    fn resize(&mut self, size: u32) -> i32 {
        VFS.lock().resize_by_handle(self.handle, size)
    }
    fn write_at(&mut self, offset: u32, bytes: &[u8]) -> i32 {
        VFS.lock().write_at_by_handle(self.handle, offset, bytes)
    }
}

impl Drop for FileIo { fn drop(&mut self) { VFS.lock().close_handle(self.handle); } }

/// Serialize a whole transfer on its inode, including independently opened
/// O_APPEND descriptions. Pin the handle until completion. User copies and
/// page reclamation run without holding the shared namespace/cache lock.
pub fn with_file_io<R>(handle: i32, length: usize, operation: impl FnOnce(&mut FileIo) -> R) -> Result<R, i32> {
    let sample = crate::kernel::event_profile::file_io_start();
    let serial = {
        let mut vfs = VFS.lock();
        let entry = vfs.file_table.get(handle as usize).filter(|entry| entry.refcount != 0).ok_or(-9)?;
        let serial = entry.io.clone();
        vfs.add_ref(handle);
        serial
    };
    let mut file = FileIo { handle };
    let _guard = serial.lock();
    crate::kernel::event_profile::file_io_finish(11, length, sample);
    Ok(operation(&mut file))
}

/// Read from a VFS file table entry by handle index.
pub fn read_by_handle(handle: i32, buf: &mut [u8]) -> i32 {
    with_file_io(handle, buf.len(), |file| file.read(buf)).unwrap_or_else(|error| error)
}

fn read_once(handle: i32, buf: &mut [u8]) -> i32 {
    let sample = crate::kernel::event_profile::file_io_start();
    let mut vfs = VFS.lock();
    crate::kernel::event_profile::file_io_finish(11, buf.len(), sample);
    let _sample = crate::kernel::event_profile::FileIoScope::start(12, buf.len());
    vfs.read_by_handle(handle, buf)
}

/// Positioned read without changing the descriptor's shared file offset.
pub fn read_at_by_handle(handle: i32, offset: u32, buf: &mut [u8]) -> i32 {
    VFS.lock().read_at_by_handle(handle, offset, buf)
}

/// Write to a VFS file table entry by handle index.
pub fn write_by_handle<A: crate::Core>(machine: &mut A, handle: i32, data: &[u8]) -> i32 {
    let _ = machine;
    with_file_io(handle, data.len(), |file| file.write(data)).unwrap_or_else(|error| error)
}

/// Atomically reserve an append range `[eof, eof + total)` for a multi-chunk
/// `O_APPEND` write, returning the starting offset if `handle` is append-mode.
pub fn reserve_append_by_handle(handle: i32, total: u32) -> Option<u32> {
    VFS.lock().reserve_append_by_handle(handle, total)
}

/// A log callback may run while VFS already holds its lock. In that case,
/// leave the bytes in the ring for the next callback or event-loop pass.
pub fn try_write_by_handle(handle: i32, data: &[u8]) -> Option<i32> {
    let mut vfs = VFS.try_lock()?;
    let serial = vfs.file_table.get(handle as usize)?.io.clone();
    let _guard = serial.try_lock()?;
    Some(vfs.write_by_handle(handle, data))
}

pub fn try_flush_by_handle(handle: i32) -> Option<i32> {
    let mut vfs = VFS.try_lock()?;
    let result = vfs.flush_handle(handle);
    Some(if result < 0 { result } else {
        match vfs.handle_object(handle) { Some(object) => object.fs.sync(), None => -9 }
    })
}

/// Persist data and metadata for a kernel-owned VFS handle.
pub fn flush_by_handle(handle: i32) -> i32 {
    sync_by_handle(handle)
}

pub fn writeback_all() -> i32 {
    let vfs = VFS.lock();
    let mut failed = false;
    for binding in &vfs.mounts {
        if let BindTarget::Server(fs) = binding.target && fs.writeback() < 0 { failed = true; }
    }
    if failed { -5 } else { 0 }
}

/// Persist an open file and the backing filesystem's device/server barrier.
pub fn sync_by_handle(handle: i32) -> i32 {
    let mut vfs = VFS.lock();
    let result = vfs.flush_handle(handle);
    if result < 0 { return result; }
    match vfs.handle_object(handle) { Some(object) => object.fs.sync(), None => -9 }
}

/// Seek on a VFS handle directly.
pub fn seek_by_handle(handle: i32, offset: i32, whence: i32) -> i32 {
    with_file_io(handle, 0, |file| file.seek(i64::from(offset), whence)).unwrap_or_else(i64::from) as i32
}

pub fn seek64_by_handle(handle: i32, offset: i64, whence: i32) -> i64 {
    with_file_io(handle, 0, |file| file.seek(offset, whence)).unwrap_or_else(i64::from)
}

/// Get file size by VFS handle.
pub fn resize_by_handle(handle: i32, size: u32) -> i32 {
    with_file_io(handle, 0, |file| file.resize(size)).unwrap_or_else(|error| error)
}

pub fn file_size_by_handle(handle: i32) -> u32 {
    VFS.lock().file_size_by_handle(handle)
}

/// A direct line to the filesystem behind one file, resolved once at open.
///
/// The media slots (CD-ROM, floppy) read and write their backing image
/// through this WITHOUT re-entering the VFS: slot I/O runs *inside* VFS
/// operations (guest reads D:\FOO → VFS → slot → image file), and the
/// global VFS lock is not reentrant. `Filesystem` calls are positional
/// (pread/pwrite-style), so no offset state lives here either.
///
/// Deliberately `Copy` with an explicit [`BackingFile::close`]: the slot
/// owns the lifecycle (clunk once, on eject), while its cursor types hold
/// working copies. If the VFS ever grows a block cache, it belongs behind
/// this seam.
#[derive(Clone, Copy)]
pub struct BackingFile {
    writable: bool,
    fs: &'static dyn Filesystem,
    handle: u64,
    size: u32,
}

// Same soundness rule as `unsafe impl Send for Vfs`: every backing-fs call
// happens with the VFS lock held — implicitly when a slot method runs inside
// a VFS operation, explicitly via [`serialize_fs`] when media code reaches
// the backing from outside (INT 13h sector I/O, insert/eject). No filesystem
// is ever entered by two cores at once.
unsafe impl Send for BackingFile {}
unsafe impl Sync for BackingFile {}

/// Hold the VFS lock without performing a VFS operation — the serialization
/// guard for direct [`BackingFile`] access from OUTSIDE a VFS call path.
/// Acquire it BEFORE any slot-internal lock (the lock order everywhere is
/// VFS → slot). Never take it inside a `Filesystem` implementation: those
/// run under the lock already.
pub struct FsSerial(#[allow(dead_code)] spin::MutexGuard<'static, Vfs>);

pub fn serialize_fs() -> FsSerial {
    FsSerial(VFS.lock())
}

impl BackingFile {
    #[cfg(test)]
    pub(crate) fn test_file(fs: &'static dyn Filesystem, node: Vnode, writable: bool) -> Self {
        Self { fs, handle: node.handle, size: node.size, writable }
    }
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Read at an absolute offset. Returns bytes read or negative errno.
    pub fn read_at(&self, offset: u32, buf: &mut [u8]) -> i32 {
        self.fs.read(self.handle, offset, buf, buf.len() as u32)
    }

    /// Permission captured from the resolved backing mount.
    pub fn writable(&self) -> bool { self.writable }

    pub fn flush(&self) -> i32 { self.fs.sync() }

    /// Write at an absolute offset. Returns bytes written or negative errno.
    pub fn write_at(&self, offset: u32, data: &[u8]) -> i32 {
        if !self.writable { return -13; }
        self.fs.write(self.handle, offset, data)
    }

    /// Release the backing fs's per-open state.
    pub fn close(self) {
        self.fs.clunk(self.handle);
    }
}

/// Open `path` directly on its backing mount for media use. The resolution
/// holds the VFS lock; the returned handle never touches it again.
///
pub fn open_backing(path: &[u8]) -> Option<BackingFile> {
    let mut vfs = VFS.lock();
    let resolved = vfs.resolve_symlinks(path, true)?;
    let object = vfs.resolve_object(&resolved, ALIAS_DEPTH)?;
    let fs = object.fs;
    let vnode = fs.open(object.subpath())?;
    let writable = vfs.may_write(object.mount_idx, object.subpath());
    Some(BackingFile { writable, fs, handle: vnode.handle, size: vnode.size })
}

/// Public mount prefix used to open an fd — `b"cdrom/"` for the CD
/// slot, `b"floppya/"`/`b"floppyb/"` for the floppy slots, `b""` for the root
/// mount. The DOS layer maps this to the drive number IOCTL 4400h reports;
/// installers verify a just-opened file really lives on the drive they are
/// probing (Tomb Raider's CD check).
pub fn mount_prefix(fd: i32, fds: &[FdKind; MAX_FDS]) -> Option<&'static [u8]> {
    let handle = vfs_handle(fds, fd).ok()?;
    VFS.lock().mount_prefix_by_handle(handle)
}

/// Stable inode for an open handle — fstat's st_ino (dynamic-linker dedup).
pub fn file_ino_by_handle(handle: i32) -> u64 {
    VFS.lock().file_ino_by_handle(handle)
}

/// Get POSIX mode bits by VFS handle. Returns 0 for an invalid handle.
pub fn file_mode_by_handle(handle: i32) -> u16 {
    VFS.lock().file_mode_by_handle(handle)
}

pub(super) fn discard_sink(handle: i32) -> bool {
    let vfs = VFS.lock();
    vfs.file_table.get(handle as usize).is_some_and(|entry| entry.refcount != 0
        && entry.writable && vfs.mount_fs(entry.mount_idx).discard_sink(entry.vnode.handle))
}

#[cfg(test)]
mod tests {
    use super::{
        DirEntry, Filesystem, Vfs, Vnode, Stat, Meta, WriteAccess, MountMode, path_ino, mount_child_in_dir,
    };
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static DIRECTORY_HANDLE_TESTS: spin::Mutex<()> = spin::Mutex::new(());
    static CREATE_CALLED: AtomicBool = AtomicBool::new(false);
    static READDIR_CALLS: AtomicUsize = AtomicUsize::new(0);
    static PATH_OPEN_CALLS: AtomicUsize = AtomicUsize::new(0);
    static NODE_OPEN_CALLS: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn root_directory_handle_is_distinct_from_invalid_handle() {
        let _guard = DIRECTORY_HANDLE_TESTS.lock();
        let handle = super::open_dir_handle(b"");
        assert!(handle >= 0);
        let mut path = [0; super::DIR_PATH_MAX];
        assert_eq!(super::dir_handle_path(handle, &mut path), Some(0));
        assert_eq!(super::dir_handle_path(-1, &mut path), None);
        super::add_dir_ref(handle);
        super::close_dir_handle(handle);
        assert_eq!(super::dir_handle_path(handle, &mut path), Some(0));
        super::close_dir_handle(handle);
        assert_eq!(super::dir_handle_path(handle, &mut path), None);
    }

    #[test]
    fn directory_identities_grow_and_keep_independent_lifetimes() {
        let _guard = DIRECTORY_HANDLE_TESTS.lock();
        let mut handles = Vec::new();
        for index in 0..96 {
            let path = alloc::format!("parent/directory{index}");
            let handle = super::open_dir_handle(path.as_bytes());
            assert!(handle >= 0 && !handles.contains(&handle));
            let mut bytes = [0; super::DIR_PATH_MAX];
            let length = super::dir_handle_path(handle, &mut bytes).unwrap();
            assert_eq!(&bytes[..length], path.as_bytes());
            handles.push(handle);
        }
        super::add_dir_ref(handles[0]);
        for &handle in &handles { super::close_dir_handle(handle); }
        let mut bytes = [0; super::DIR_PATH_MAX];
        assert_eq!(super::dir_handle_path(handles[0], &mut bytes), Some(b"parent/directory0".len()));
        for &handle in &handles[1..] { assert_eq!(super::dir_handle_path(handle, &mut bytes), None); }
        super::close_dir_handle(handles[0]);
        assert_eq!(super::dir_handle_path(handles[0], &mut bytes), None);
    }

    struct MetadataFs {
        reads: core::cell::Cell<usize>,
        listings: core::cell::Cell<usize>,
        path_metadata: core::cell::Cell<usize>,
        size: core::cell::Cell<u32>,
        mode: core::cell::Cell<u16>,
    }

    impl Filesystem for MetadataFs {
        fn open(&self, _path: &[u8]) -> Option<Vnode> { None }
        fn stat(&self, path: &[u8], _: bool) -> Option<super::Stat> {
            matches!(path, b"one" | b"two" | b"link").then_some(super::Stat {
                size: self.size.get(), mode: self.mode.get(), is_dir: false,
                is_symlink: path == b"link", ino: if path == b"link" { 43 } else { 42 }, mtime: None,
            })
        }
        fn root_node(&self) -> Option<u64> { Some(2) }
        fn readdir_node(&self, node: u64, cookie: u64, out: &mut Vec<DirEntry>, max: usize) -> Option<u64> {
            assert_eq!(node, 2);
            self.readdir(b"", cookie, out, max)
        }
        fn open_node(&self, node: u64) -> Option<Vnode> {
            (node == 42).then_some(Vnode { handle: node, size: self.size.get(), mode: 0o644 })
        }
        fn file_identity(&self, handle: u64) -> Option<u64> { Some(handle) }
        fn stat_node(&self, node: u64) -> Option<(Stat, Meta)> {
            assert_eq!(node, 42);
            Some((Stat { size: self.size.get(), mode: self.mode.get(), mtime: Some(1234),
                is_dir: false, is_symlink: false, ino: node },
                Meta { uid: 42, gid: 123, mode: self.mode.get() as u32 }))
        }
        fn meta_node(&self, node: u64) -> Option<super::Meta> {
            Some(super::Meta { uid: node as u32, gid: 123, mode: 0o644 })
        }
        fn meta(&self, _path: &[u8]) -> Option<super::Meta> {
            self.path_metadata.set(self.path_metadata.get() + 1);
            Some(super::Meta { uid: 42, gid: 123, mode: self.mode.get() as u32 })
        }
        fn set_meta(&self, _: &[u8], _: u32, _: u32, mode: u32) -> bool { self.mode.set(mode as u16); true }
        fn readlink_node(&self, node: u64, out: &mut [u8]) -> Option<usize> {
            if node != 43 || out.len() < 3 { return None; }
            out[..3].copy_from_slice(b"one");
            Some(3)
        }
        fn read(&self, _handle: u64, offset: u32, out: &mut [u8], size: u32) -> i32 {
            self.reads.set(self.reads.get() + 1);
            let n = out.len().min(size.saturating_sub(offset) as usize);
            out[..n].fill(0x42);
            n as i32
        }
        fn write(&self, _handle: u64, offset: u32, bytes: &[u8]) -> i32 {
            self.size.set(self.size.get().max(offset + bytes.len() as u32));
            bytes.len() as i32
        }
        fn resize(&self, _handle: u64, size: u32) -> i32 { self.size.set(size); 0 }
        fn dir_exists(&self, path: &[u8]) -> bool { path.is_empty() }
        fn readdir(&self, path: &[u8], cookie: u64, out: &mut Vec<DirEntry>, _max: usize) -> Option<u64> {
            assert!(path.is_empty() && cookie == 0);
            self.listings.set(self.listings.get() + 1);
            for name in [b"one".as_slice(), b"two", b"link"] {
                out.push(DirEntry {
                    name: name.to_vec(), name_len: name.len(), size: self.size.get(),
                    is_dir: false, is_symlink: name == b"link", mode: self.mode.get(),
                    dos_attributes: None, mtime: 0, node: if name == b"link" { 43 } else { 42 },
                    short_name: None, mount_idx: 0,
                });
            }
            None
        }
    }

    #[test]
    fn case_path_reuses_listing_and_preserves_link_spelling() {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0), listings: core::cell::Cell::new(0),
            path_metadata: core::cell::Cell::new(0), size: core::cell::Cell::new(1),
            mode: core::cell::Cell::new(0o644),
        }));
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        assert_eq!(vfs.resolve_case_path(b"ONE"), Some(b"one".to_vec()));
        assert_eq!(vfs.resolve_case_path(b"LiNk"), Some(b"link".to_vec()));
        assert_eq!(vfs.resolve_case_path(b"missing"), None);
        assert_eq!(fs.listings.get(), 1);
        assert!(vfs.resolve_symlinks(b"ONE", true).is_none());
    }

    #[test]
    fn directory_batch_retries_unconsumed_entry_and_resumes_cursor() {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0), listings: core::cell::Cell::new(0),
            path_metadata: core::cell::Cell::new(0), size: core::cell::Cell::new(1),
            mode: core::cell::Cell::new(0o644),
        }));
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        vfs.bind(b"alias/", b"", MountMode::Replace);
        let mut names = Vec::new();
        let next = vfs.visit_directory(b"alias", 0, |index, entry| {
            if !names.is_empty() { return false; }
            names.push((index, entry.name.clone())); true
        });
        assert_eq!(next, 1);
        let listings = fs.listings.get();
        assert_eq!(vfs.visit_directory(b"alias", next, |index, entry| {
            names.push((index, entry.name.clone())); true
        }), 3);
        assert_eq!(names, alloc::vec![(0, b"one".to_vec()), (1, b"two".to_vec()), (2, b"link".to_vec())]);
        assert_eq!(fs.listings.get(), listings);
        assert_eq!(vfs.visit_directory(b"alias", 3, |_, _| panic!("past end")), 3);
    }

    #[test]
    fn open_metadata_uses_live_inode_and_ignores_reused_unlinked_name() {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0), listings: core::cell::Cell::new(0),
            path_metadata: core::cell::Cell::new(0), size: core::cell::Cell::new(1),
            mode: core::cell::Cell::new(0o644),
        }));
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        let handle = vfs.open_to_handle(b"one");
        assert!(handle >= 0);
        let ino = vfs.file_ino_by_handle(handle);
        let counts = (fs.listings.get(), fs.path_metadata.get());
        fs.size.set(4097);
        fs.mode.set(0o640);
        for _ in 0..100 {
            let (stat, owner) = vfs.handle_stat(handle).unwrap();
            assert_eq!((stat.size, stat.mode, stat.ino, stat.mtime), (4097, 0o640, ino, Some(1234)));
            assert_eq!(owner, Some((42, 123)));
        }
        assert_eq!((fs.listings.get(), fs.path_metadata.get()), counts);
        vfs.mtimes.insert(b"one".to_vec(), 5678);
        vfs.modes.insert(b"one".to_vec(), 0o600);
        let (stat, _) = vfs.handle_stat(handle).unwrap();
        assert_eq!((stat.mtime, stat.mode), (Some(5678), 0o600));
        // These path overrides now belong to a replacement, not this open inode.
        vfs.file_table[handle as usize].unlinked = true;
        let (stat, owner) = vfs.handle_stat(handle).unwrap();
        assert_eq!((stat.size, stat.mode, stat.ino, stat.mtime), (4097, 0o640, ino, Some(1234)));
        assert_eq!(owner, Some((42, 123)));
        vfs.close_handle(handle);
        assert!(vfs.handle_stat(handle).is_none());
        assert!(vfs.handle_stat(-1).is_none());
    }

    #[test]
    fn character_device_truncation_preserves_unrelated_directory_cache() {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0),
            listings: core::cell::Cell::new(0), path_metadata: core::cell::Cell::new(0),
            size: core::cell::Cell::new(1), mode: core::cell::Cell::new(0o644),
        }));
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        vfs.mount(b"dev/", &crate::kernel::fs::devices::DEVICES);
        assert_eq!(vfs.stat(b"one", true).unwrap().size, 1);
        assert!(!vfs.path_exists(b"missing"));
        let listings = fs.listings.get();
        for _ in 0..3 {
            let handle = vfs.create_to_handle(b"dev/null");
            assert!(handle >= 0);
            assert_eq!(vfs.write_by_handle(handle, b"discarded"), 9);
            assert_eq!(vfs.file_table[handle as usize].vnode.size, 0);
            assert!(!vfs.file_table[handle as usize].mtime_dirty);
            assert_eq!(vfs.read_by_handle(handle, &mut [0; 1]), 0);
            vfs.close_handle(handle);
            assert_eq!(vfs.stat(b"one", true).unwrap().size, 1);
            assert!(!vfs.path_exists(b"missing"));
            assert_eq!(fs.listings.get(), listings);
        }
    }

    #[test]
    fn inode_metadata_and_writes_preserve_cached_names_and_aliases() {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0),
            listings: core::cell::Cell::new(0), path_metadata: core::cell::Cell::new(0),
            size: core::cell::Cell::new(1), mode: core::cell::Cell::new(0o644),
        }));
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        vfs.bind(b"alias/", b"", super::MountMode::Replace);
        for name in [b"one".as_slice(), b"two", b"alias/one", b"alias/two"] {
            assert_eq!(vfs.stat(name, true).unwrap().size, 1);
            assert_eq!(vfs.ownership(name, true), Some((42, 123)));
        }
        assert_eq!(vfs.ownership(b"link", true), Some((42, 123)));
        assert_eq!(vfs.ownership(b"link", false), Some((43, 123)));
        assert!(!vfs.path_exists(b"missing"));
        let file = vfs.open_to_handle(b"one");
        assert!(file >= 0);
        let listings = fs.listings.get();
        let generation = vfs.dir_generation;
        assert_eq!(vfs.write_at_by_handle(file, 1, b"grown"), 5);
        assert_ne!(vfs.dir_generation, generation);
        for name in [b"one".as_slice(), b"two", b"alias/one", b"alias/two"] {
            assert_eq!(vfs.stat(name, true).unwrap().size, 6);
        }
        assert_eq!(vfs.resize_by_handle(file, 3), 0);
        assert_eq!(vfs.stat(b"alias/two", true).unwrap().size, 3);
        assert!(!vfs.path_exists(b"missing"));
        assert_eq!(fs.listings.get(), listings);
        assert_eq!(fs.path_metadata.get(), 0);
        assert_eq!(vfs.close_handle(file), 0);
    }


    #[test]
    fn namespace_edits_invalidate_aliases_and_keep_unrelated_directory_caches() {
        let data = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let other = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        assert_eq!(data.mkdir(b"parent"), 0);
        assert_eq!(other.mkdir(b"keep"), 0);
        let mut vfs = Vfs::new();
        vfs.mount(b"source/", data);
        vfs.mount(b"second-source/", data);
        vfs.mount(b"other/", other);
        vfs.bind(b"alias/", b"source/", super::MountMode::Replace);
        assert!(!vfs.path_exists(b"source/parent/new"));
        assert!(!vfs.path_exists(b"alias/parent/new"));
        assert!(!vfs.path_exists(b"second-source/parent/new"));
        assert!(!vfs.path_exists(b"other/keep/missing"));
        assert!(vfs.dir_cache.contains_key(b"other/keep".as_slice()));
        assert_eq!(vfs.mkdir(b"source/parent/new"), 0);
        assert!(vfs.dir_cache.contains_key(b"other/keep".as_slice()));
        assert!(vfs.dir_exists(b"source/parent/new"));
        assert!(vfs.dir_exists(b"alias/parent/new"));
        assert!(vfs.dir_exists(b"second-source/parent/new"));
        assert!(!vfs.path_exists(b"alias/parent/new/child"));
        assert_eq!(vfs.rename(b"source/parent/new", b"source/parent/moved"), 0);
        assert!(!vfs.dir_exists(b"alias/parent/new"));
        assert!(vfs.dir_exists(b"alias/parent/moved"));
        assert!(vfs.dir_exists(b"second-source/parent/moved"));
        assert!(vfs.dir_cache.contains_key(b"other/keep".as_slice()));
        assert_eq!(vfs.rmdir(b"source/parent/moved"), 0);
        assert!(!vfs.dir_exists(b"alias/parent/moved"));
        assert!(!vfs.dir_exists(b"second-source/parent/moved"));
    }

    #[test]
    fn temp_writes_rename_and_unlink_preserve_unrelated_names_and_file_pages() {
        let hot = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0), listings: core::cell::Cell::new(0),
            path_metadata: core::cell::Cell::new(0), size: core::cell::Cell::new(1), mode: core::cell::Cell::new(0o644),
        }));
        let temp = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let mut vfs = Vfs::new();
        vfs.mount(b"", hot); vfs.mount(b"tmp/", temp);
        vfs.bind(b"temp-alias/", b"tmp/", MountMode::Replace);
        let file = vfs.open_to_handle(b"one"); assert!(file >= 0);
        assert_eq!(vfs.cached_read(file, 0, &mut [0; 1]), 1);
        assert!(!vfs.path_exists(b"missing"));
        let listings = hot.listings.get();
        let key = vfs.mapping_key(file, 0).unwrap();
        for _ in 0..3 {
            assert!(!vfs.path_exists(b"temp-alias/new"));
            let writer = vfs.create_to_handle(b"tmp/new"); assert!(writer >= 0);
            assert_eq!(vfs.write_by_handle(writer, b"abc"), 3);
            assert_eq!(vfs.close_handle(writer), 0);
            assert_eq!(vfs.stat(b"temp-alias/new", true).unwrap().size, 3);
            assert!(vfs.file_pages.contains_key(&key), "TEMP create/write retains hot file bytes");
            assert_eq!(vfs.rename(b"tmp/new", b"tmp/moved"), 0);
            assert!(!vfs.path_exists(b"temp-alias/new"));
            assert_eq!(vfs.stat(b"temp-alias/moved", true).unwrap().size, 3);
            assert!(vfs.file_pages.contains_key(&key), "unrelated rename retains hot bytes");
            assert_eq!(vfs.delete(b"tmp/moved"), 0);
            assert!(!vfs.path_exists(b"temp-alias/moved"));
            assert!(vfs.file_pages.contains_key(&key), "unrelated unlink retains hot bytes");
            assert_eq!(vfs.stat(b"two", true).unwrap().size, 1);
            assert!(!vfs.path_exists(b"missing"));
            assert_eq!(hot.listings.get(), listings, "TEMP activity retains header/library name lookups");
            assert_eq!(vfs.cached_read(file, 0, &mut [0; 1]), 1);
            assert_eq!(hot.reads.get(), 1, "no backend reload of unrelated file");
        }
        assert_eq!(vfs.close_handle(file), 0);
    }

    #[test]
    fn path_identity_rename_and_unlink_retire_only_affected_bytes() {
        let data = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        assert_eq!(data.mkdir(b"old"), 0);
        let mut vfs = Vfs::new(); vfs.mount(b"", data);
        for (path, bytes) in [(b"old/file".as_slice(), b"old".as_slice()), (b"keep", b"keep"), (b"replacement", b"new")] {
            let file = vfs.create_to_handle(path); assert!(file >= 0);
            assert_eq!(vfs.write_by_handle(file, bytes), bytes.len() as i32);
            assert_eq!(vfs.cached_read(file, 0, &mut [0; 4]), bytes.len() as i32);
            assert_eq!(vfs.close_handle(file), 0);
        }
        let keep = (0, path_ino(b"keep"), 0);
        let old = (0, path_ino(b"old/file"), 0);
        assert!(vfs.file_pages.contains_key(&old));
        assert_eq!(vfs.rename(b"old", b"moved"), 0);
        assert!(!vfs.file_pages.contains_key(&old));
        assert!(!vfs.cached_paths.contains_key(&(0, old.1)));
        assert!(vfs.file_pages.contains_key(&keep));
        let file = vfs.open_to_handle(b"moved/file"); assert!(file >= 0);
        let mut bytes = [0; 4]; assert_eq!(vfs.cached_read(file, 0, &mut bytes), 3);
        assert_eq!(&bytes[..3], b"old"); assert_eq!(vfs.close_handle(file), 0);
        // A no-replace failure retains cached bytes; POSIX replacement must
        // retire them even on FAT so the next read sees the new file.
        let moved = (0, path_ino(b"moved/file"), 0);
        assert_eq!(vfs.rename(b"replacement", b"moved/file"), -17);
        assert!(vfs.file_pages.contains_key(&moved));
        assert_eq!(vfs.rename_inner(b"replacement", b"moved/file", true), 0);
        assert!(!vfs.file_pages.contains_key(&moved));
        let file = vfs.open_to_handle(b"moved/file"); assert!(file >= 0);
        assert_eq!(vfs.cached_read(file, 0, &mut bytes), 3); assert_eq!(&bytes[..3], b"new");
        assert!(vfs.file_pages.contains_key(&keep)); assert_eq!(vfs.close_handle(file), 0);
        assert_eq!(vfs.delete(b"moved/file"), 0);
        assert!(!vfs.cached_paths.contains_key(&(0, path_ino(b"moved/file"))));
        assert!(vfs.file_pages.contains_key(&keep));
    }

    #[test]
    fn chmod_refreshes_hard_links_and_bind_aliases_without_rescanning_other_mounts() {
        let data = alloc::boxed::Box::leak(alloc::boxed::Box::new(MetadataFs {
            reads: core::cell::Cell::new(0),
            listings: core::cell::Cell::new(0), path_metadata: core::cell::Cell::new(0),
            size: core::cell::Cell::new(1), mode: core::cell::Cell::new(0o644),
        }));
        let other = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        assert_eq!(other.mkdir(b"keep"), 0);
        let mut vfs = Vfs::new();
        vfs.mount(b"source/", data);
        vfs.mount(b"other/", other);
        vfs.bind(b"alias/", b"source/", super::MountMode::Replace);
        assert_eq!(vfs.stat(b"source/two", true).unwrap().mode, 0o644);
        assert_eq!(vfs.stat(b"alias/two", true).unwrap().mode, 0o644);
        assert!(!vfs.path_exists(b"other/keep/missing"));
        assert_eq!(vfs.set_path_mode(b"source/one", 0o600), 0);
        assert_eq!(vfs.stat(b"source/two", true).unwrap().mode, 0o600);
        assert_eq!(vfs.stat(b"alias/two", true).unwrap().mode, 0o600);
        assert!(vfs.dir_cache.contains_key(b"other/keep".as_slice()));
    }

    #[test]
    fn fat_root_keeps_exact_vfs_names_and_aliases_as_metadata() {
        use crate::kernel::fs::fat::{FatFs, VolumeIo, tests::formatted};
        let (_, volume) = formatted(fatfs::FatType::Fat12, 2880);
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(FatFs::new(VolumeIo::new(volume, true)).unwrap()));
        assert_eq!(fs.mkdir(b"HOME"), 0);
        assert_eq!(fs.mkdir(b"HOME/RETROOS"), 0);
        let node = fs.create(b"HOME/RETROOS/My long document.txt").unwrap();
        assert_eq!(fs.write(node.handle, 0, b"hello"), 5);
        fs.clunk(node.handle);
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        vfs.mounts[0].access = WriteAccess::None;
        let long = b"HOME/RETROOS/My long document.txt";
        assert_eq!(vfs.resolve_symlinks(long, true).unwrap(), long);
        assert!(vfs.resolve_symlinks(b"home/retroos/My long document.txt", true).is_none());
        assert_eq!(vfs.open_to_handle(b"HOME/RETROOS/my LONG document.TXT"), -2);
        let mut entries = Vec::new();
        fs.readdir(b"HOME/RETROOS", 0, &mut entries, 8);
        let short = entries[0].short_name.unwrap();
        let mut short_path = b"HOME/RETROOS/".to_vec();
        short_path.extend_from_slice(short.as_bytes());
        assert!(vfs.resolve_symlinks(&short_path, true).is_none());
        let handle = vfs.open_to_handle(long);
        assert!(handle >= 0);
        vfs.close_handle(handle);
        assert_eq!(vfs.create_to_handle(b"HOME/RETROOS/DENIED.TXT"), -13);
        vfs.mounts[0].access = WriteAccess::Delegated;
        assert_eq!(vfs.delete(b"HOME/RETROOS/my long document.txt"), -2);
        assert_eq!(vfs.rename(b"HOME/RETROOS/my long document.txt", b"HOME/RETROOS/renamed.txt"), -2);
        assert_eq!(vfs.rmdir(b"HOME/retroos"), -2);
        assert_eq!(vfs.mkdir(b"HOME/retroos"), -17);
        // An unavailable spelling must not truncate a different existing
        // name just because the FAT library's internal lookup folds case.
        assert!(vfs.create_to_handle(b"HOME/RETROOS/my long document.txt") < 0);
        assert!(vfs.create_to_handle(&short_path) < 0);
        let handle = vfs.open_to_handle(long);
        let mut data = [0; 5];
        assert_eq!(vfs.read_by_handle(handle, &mut data), 5);
        assert_eq!(&data, b"hello");
        vfs.close_handle(handle);
        let handle = vfs.create_to_handle(b"HOME/RETROOS/ALLOWED.TXT");
        assert!(handle >= 0);
        vfs.close_handle(handle);
    }

    #[test]
    fn file_mount_prefix_uses_public_bind_instead_of_hidden_server() {
        use crate::kernel::fs::fat::{FatFs, VolumeIo, tests::formatted};
        let (_, volume) = formatted(fatfs::FatType::Fat12, 2880);
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(
            FatFs::new(VolumeIo::new(volume, true)).unwrap()));
        let node = fs.create(b"FILE.TXT").unwrap();
        fs.clunk(node.handle);
        let mut vfs = Vfs::new();
        vfs.mount(b"mountfs/0/", fs);
        vfs.mounts[0].listed = false;
        vfs.bind(b"disk1/", b"mountfs/0/", super::MountMode::Replace);
        let handle = vfs.open_to_handle(b"disk1/FILE.TXT");
        assert!(handle >= 0);
        assert_eq!(vfs.file_table[handle as usize].mount_idx, 0);
        assert_eq!(vfs.mount_prefix_by_handle(handle), Some(b"disk1/".as_slice()));
        vfs.close_handle(handle);
        assert_eq!(vfs.mount_prefix_by_handle(handle), None);
    }

    #[test]
    fn whole_file_locks_share_dup_ownership_and_release_on_last_close() {
        let fs = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let node = fs.create(b"LOCK").unwrap();
        fs.clunk(node.handle);
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        let a = vfs.install_handle(b"LOCK", 42, 0, fs.open(b"LOCK").unwrap(), true);
        let b = vfs.install_handle(b"LOCK", 42, 0, fs.open(b"LOCK").unwrap(), true);
        assert_eq!(vfs.flock(a, 1), 0);
        assert_eq!(vfs.flock(b, 1), 0);
        assert_eq!(vfs.flock(a, 2 | 4), -11); // Conversion releases a's shared lock.
        assert_eq!(vfs.flock(b, 2), 0);
        assert_eq!(vfs.flock(a, 1 | 4), -11);
        vfs.add_ref(b);
        assert_eq!(vfs.close_handle(b), 0);
        assert_eq!(vfs.flock(a, 2 | 4), -11);
        assert_eq!(vfs.close_handle(b), 0);
        assert_eq!(vfs.flock(a, 2 | 4), 0);
        assert_eq!(vfs.flock(a, 8), 0);
        assert_eq!(vfs.flock(a, 3), -22);
        assert_eq!(vfs.flock(a, 0x102), -22);
        assert_eq!(vfs.flock(b, 2), -9);
        vfs.close_handle(a);
    }

    #[test]
    fn positioned_reads_preserve_the_shared_file_offset() {
        struct Bytes;
        impl Filesystem for Bytes {
            fn open(&self, _: &[u8]) -> Option<Vnode> { Some(Vnode { handle: 1, size: 26, mode: 0o444 }) }
            fn read(&self, _: u64, offset: u32, out: &mut [u8], _: u32) -> i32 {
                let data = b"abcdefghijklmnopqrstuvwxyz";
                let start = (offset as usize).min(data.len());
                let n = out.len().min(data.len() - start);
                out[..n].copy_from_slice(&data[start..start+n]); n as i32
            }
            fn readdir(&self, _: &[u8], _: u64, _: &mut Vec<DirEntry>, _: usize) -> Option<u64> { None }
            fn dir_exists(&self, path: &[u8]) -> bool { path.is_empty() }
        }
        static BYTES: Bytes = Bytes;
        let mut vfs = super::Vfs::new(); vfs.mount(b"", &BYTES);
        let h = vfs.install_handle(b"file", 1, 0, BYTES.open(b"file").unwrap(), false); assert!(h >= 0);
        let mut buf = [0; 3];
        assert_eq!(vfs.read_by_handle(h, &mut buf), 3); assert_eq!(&buf, b"abc");
        assert_eq!(vfs.read_at_by_handle(h, 20, &mut buf), 3); assert_eq!(&buf, b"uvw");
        assert_eq!(vfs.read_by_handle(h, &mut buf), 3); assert_eq!(&buf, b"def");
        assert_eq!(vfs.read_at_by_handle(-1, 0, &mut buf), -9);
        vfs.close_handle(h);
    }

    struct OwnedFs {
        file: spin::Mutex<super::Meta>,
        fail_set_meta: core::sync::atomic::AtomicBool,
    }

    impl Filesystem for OwnedFs {
        fn stat(&self, path: &[u8], _: bool) -> Option<super::Stat> {
            let meta = self.meta(path)?;
            Some(super::Stat { mtime: None, size: 0, mode: meta.mode as u16,
                is_dir: path != b"home/file", is_symlink: false, ino: 0 })
        }
        fn open(&self, _path: &[u8]) -> Option<Vnode> { None }
        fn read(&self, _handle: u64, _offset: u32, _buf: &mut [u8], _size: u32) -> i32 { -5 }
        fn readdir(&self, dir: &[u8], cookie: u64, out: &mut Vec<DirEntry>, max: usize) -> Option<u64> {
            if cookie != 0 || max == 0 { return None; }
            let (name, is_dir) = match dir {
                b"" => (b"home".as_slice(), true),
                b"home" => (b"file".as_slice(), false),
                _ => return None,
            };
            out.push(DirEntry { name: name.to_vec(), name_len: name.len(),
                short_name: None, size: 0, is_dir, is_symlink: false,
                mode: 0o444, dos_attributes: None, mtime: 0, node: 0, mount_idx: 0 });
            None
        }
        fn dir_exists(&self, path: &[u8]) -> bool { path == b"home" }
        fn meta(&self, path: &[u8]) -> Option<super::Meta> {
            match path {
                b"" => Some(super::Meta { uid: 0, gid: 0, mode: 0o755 }),
                b"home" => Some(super::Meta { uid: 1000, gid: 1001, mode: 0o755 }),
                b"home/file" => Some(*self.file.lock()),
                _ => None,
            }
        }
        fn set_meta(&self, path: &[u8], uid: u32, gid: u32, mode: u32) -> bool {
            if path != b"home/file" || self.fail_set_meta.load(Ordering::Relaxed) { return false; }
            *self.file.lock() = super::Meta { uid, gid, mode };
            true
        }
        fn set_times(&self, path: &[u8], _: Option<u32>, _: Option<u32>) -> i32 {
            if path == b"home/file" { 0 } else { -2 }
        }
    }

    #[test]
    fn owners_can_restore_timestamps_on_read_only_files() {
        use crate::kernel::fs::grant::Grant;
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(OwnedFs {
            file: spin::Mutex::new(super::Meta { uid: 1000, gid: 999, mode: 0o444 }),
            fail_set_meta: core::sync::atomic::AtomicBool::new(false),
        }));
        let mut vfs = Vfs::new(); vfs.mount(b"", fs);
        vfs.mounts[0].access = WriteAccess::Granted(Grant::from_home(fs, b"home").unwrap());
        assert!(!vfs.may_write(0, b"home/file"));
        assert_eq!(vfs.set_times(b"home/file", true, Some(123), Some(456)), 0);
        assert_eq!(vfs.mtimes.get(b"home/file".as_slice()), Some(&456));
        fs.file.lock().uid = 2000;
        assert_eq!(vfs.set_times(b"home/file", true, None, Some(789)), -1);
        vfs.mounts[0].access = WriteAccess::None;
        assert_eq!(vfs.set_times(b"home/file", true, None, Some(789)), -30);
    }

    #[test]
    fn namespace_removal_uses_parent_permissions_not_victim_write_bit() {
        use crate::kernel::fs::grant::Grant;
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(OwnedFs {
            file: spin::Mutex::new(super::Meta { uid: 2000, gid: 999, mode: 0o444 }),
            fail_set_meta: core::sync::atomic::AtomicBool::new(false),
        }));
        let mut vfs = Vfs::new(); vfs.mount(b"", fs);
        vfs.mounts[0].access = WriteAccess::Granted(Grant::from_home(fs, b"home").unwrap());
        assert!(!vfs.may_write(0, b"home/file"));
        assert_eq!(vfs.check_remove(0, b"home/file"), Ok(()));
        vfs.mounts[0].access = WriteAccess::None;
        assert_eq!(vfs.check_remove(0, b"home/file"), Err(-30));
    }

    #[test]
    fn ext4_grant_uses_home_uid_and_owner_write_and_claims_new_files() {
        use crate::kernel::fs::grant::Grant;
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(OwnedFs {
            file: spin::Mutex::new(super::Meta { uid: 1000, gid: 999, mode: 0o644 }),
            fail_set_meta: core::sync::atomic::AtomicBool::new(false),
        }));
        let grant = Grant::from_home(fs, b"home/").unwrap();
        assert!(Grant::from_home(fs, b"missing").is_none());
        let mut vfs = Vfs::new();
        vfs.mount(b"", fs);
        vfs.mounts[0].access = WriteAccess::Granted(grant);
        // Ordinary Linux copies work even with a different group.
        assert!(vfs.may_write(0, b"home/file"));
        assert!(vfs.may_write_parent(0, b"home/new"));
        assert!(!vfs.may_write(0, b"missing"));
        // A matching group or world-write does not grant another owner access.
        *fs.file.lock() = super::Meta { uid: 2000, gid: 1001, mode: 0o666 };
        assert!(!vfs.may_write(0, b"home/file"));
        *fs.file.lock() = super::Meta { uid: 1000, gid: 1001, mode: 0o464 };
        assert!(!vfs.may_write(0, b"home/file"));
        // Drivers may create files with a default UID. Claiming them stamps
        // the home UID, preserves their group, and makes them reopenable.
        *fs.file.lock() = super::Meta { uid: 0, gid: 999, mode: 0o444 };
        assert!(vfs.claim(0, b"home/file"));
        let meta = fs.meta(b"home/file").unwrap();
        assert_eq!((meta.uid, meta.gid, meta.mode), (1000, 999, 0o644));
        assert!(vfs.may_write(0, b"home/file"));
        // Missing metadata or a failed ownership update must not be accepted.
        assert!(!vfs.claim(0, b"missing"));
        *fs.file.lock() = super::Meta { uid: 0, gid: 999, mode: 0o664 };
        fs.fail_set_meta.store(true, Ordering::Relaxed);
        assert!(!vfs.claim(0, b"home/file"));
        assert_eq!(fs.meta(b"home/file").unwrap().uid, 0);
        assert!(!vfs.may_write(0, b"home/file"));
    }

    #[test]
    fn bound_files_use_target_metadata_even_when_missing_from_the_parent() {
        use crate::kernel::fs::session;
        let runtime = alloc::boxed::Box::leak(session::new());
        let backing = alloc::boxed::Box::leak(session::new());
        let old = runtime.create(b"USER.INI").unwrap();
        assert_eq!(runtime.write(old.handle, 0, b"old"), 3);
        runtime.clunk(old.handle);
        for name in [b"settings".as_slice(), b"mounts".as_slice()] {
            let file = backing.create(name).unwrap();
            assert_eq!(backing.write(file.handle, 0, b"disk settings"), 13);
            backing.clunk(file.handle);
        }
        let mut vfs = Vfs::new();
        vfs.mount(b"", runtime);
        vfs.mount(b"backing/", backing);
        vfs.bind(b"USER.INI", b"backing/settings", super::MountMode::Replace);
        vfs.bind(b"BOOT.INI", b"backing/mounts", super::MountMode::Replace);
        for name in [b"USER.INI".as_slice(), b"BOOT.INI".as_slice()] {
            assert!(!vfs.dir_exists(name), "file bind must not synthesize a directory");
            let stat = vfs.stat(name, true).unwrap();
            assert_eq!(stat.size, 13);
            assert!(!stat.is_dir);
            let handle = vfs.open_to_handle(name);
            assert!(handle >= 0);
            let mut bytes = [0; 13];
            assert_eq!(vfs.read_by_handle(handle, &mut bytes), 13);
            assert_eq!(&bytes, b"disk settings");
            vfs.close_handle(handle);
        }
    }

    struct FailingCreateFs;
    static FAILING_CREATE_FS: FailingCreateFs = FailingCreateFs;

    impl Filesystem for FailingCreateFs {
        fn open(&self, _path: &[u8]) -> Option<Vnode> { None }

        fn read(&self, _handle: u64, _offset: u32, _buf: &mut [u8], _size: u32) -> i32 {
            -5
        }

        fn readdir(
            &self,
            _dir: &[u8],
            _cookie: u64,
            _out: &mut Vec<DirEntry>,
            _max: usize,
        ) -> Option<u64> {
            None
        }

        fn dir_exists(&self, _path: &[u8]) -> bool { false }

        fn create(&self, _path: &[u8]) -> Option<Vnode> {
            CREATE_CALLED.store(true, Ordering::Relaxed);
            None
        }

        fn supports_create(&self) -> bool { true }
    }

    #[test]
    fn failed_supported_create_is_not_reported_as_unsupported() {
        CREATE_CALLED.store(false, Ordering::Relaxed);
        let mut vfs = Vfs::new();
        vfs.mount(b"", &FAILING_CREATE_FS);
        vfs.mounts[0].access = WriteAccess::Delegated;

        assert_eq!(vfs.create_to_handle(b"failed.txt"), -13);
        assert!(CREATE_CALLED.load(Ordering::Relaxed));
        assert!(vfs.resolve_object(b"failed.txt", 8).is_none());
    }

    #[test]
    fn nested_mounts_accept_normalized_directory_paths() {
        assert_eq!(mount_child_in_dir(b"home/retroos/", b""), Some(&b"home"[..]));
        assert_eq!(mount_child_in_dir(b"home/retroos/", b"home"), Some(&b"retroos"[..]));
        assert_eq!(mount_child_in_dir(b"home/retroos/", b"hom"), None);
        assert_eq!(mount_child_in_dir(b"home/retroos/", b"home/retroos"), None);
        assert_eq!(
            mount_child_in_dir(b"home/retroos/proc/", b"home/retroos"),
            Some(&b"proc"[..]),
        );
        assert_eq!(
            mount_child_in_dir(b"home/retroos/proc/", b"home/retroos/"),
            Some(&b"proc"[..]),
        );
    }

    /// A filesystem in which every path exists, for tests about NAMESPACE
    /// resolution rather than about any backend's contents.
    struct AnyFs;
    static ANY_FS: AnyFs = AnyFs;

    impl Filesystem for AnyFs {
        fn open(&self, _path: &[u8]) -> Option<Vnode> {
            Some(Vnode { handle: 1, size: 1, mode: 0o444 })
        }
        fn read(&self, _h: u64, _o: u32, _b: &mut [u8], _s: u32) -> i32 { 0 }

        /// Every directory holds one subdirectory `DN` holding one file.
        /// A trailing slash is REJECTED, as a real backend does -- that is
        /// exactly the shape that made a bind point list as empty.
        fn readdir(&self, dir: &[u8], cookie: u64, out: &mut Vec<DirEntry>, _m: usize)
            -> Option<u64>
        {
            if dir.last() == Some(&b'/') { return None; }
            if cookie != super::READDIR_START { return None; }
            let last = dir.rsplit(|b| *b == b'/').next().unwrap_or(b"");
            let listing: &[(&[u8], bool)] = match last {
                // A mounted volume's own root arrives as an empty subpath,
                // so this listing serves both `/` and each volume root.
                b"" => &[(b"home", true), (b"RETROOS", true)],
                b"home" => &[(b"retroos", true)],
                b"retroos" | b"bootfs" => &[(b"RETROOS", true)],
                b"RETROOS" => &[(b"DN", true)],
                b"DN" => &[(b"DN.COM", false)],
                _ => return None,
            };
            for &(name, is_dir) in listing {
                let mut entry = DirEntry {
                    name: alloc::vec![0; name.len()], name_len: name.len(), size: 1,
                    short_name: None, is_dir, is_symlink: false, mode: 0o444,
                    dos_attributes: None, mtime: 0, node: 0, mount_idx: 0,
                };
                entry.name[..name.len()].copy_from_slice(name);
                out.push(entry);
            }
            None
        }
        fn clunk(&self, _handle: u64) -> i32 { 0 }
        fn dir_exists(&self, path: &[u8]) -> bool { path.last() != Some(&b'/') }
    }

    struct NodeFs;
    static NODE_FS: NodeFs = NodeFs;

    impl Filesystem for NodeFs {
        fn root_node(&self) -> Option<u64> { Some(2) }

        fn open(&self, _path: &[u8]) -> Option<Vnode> {
            PATH_OPEN_CALLS.fetch_add(1, Ordering::Relaxed);
            None
        }

        fn open_node(&self, node: u64) -> Option<Vnode> {
            NODE_OPEN_CALLS.fetch_add(1, Ordering::Relaxed);
            Some(Vnode { handle: node, size: 1, mode: 0o444 })
        }

        fn readlink_node(&self, node: u64, out: &mut [u8]) -> Option<usize> {
            let target = match node {
                13 => b"one".as_slice(),
                21 => b"dir".as_slice(),
                _ => return None,
            };
            if out.len() < target.len() { return None; }
            out[..target.len()].copy_from_slice(target);
            Some(target.len())
        }

        fn read(&self, _handle: u64, _offset: u32, _buf: &mut [u8], _size: u32) -> i32 { 0 }

        fn readdir(
            &self,
            dir: &[u8],
            cookie: u64,
            out: &mut Vec<DirEntry>,
            _max: usize,
        ) -> Option<u64> {
            READDIR_CALLS.fetch_add(1, Ordering::Relaxed);
            if cookie != 0 {
                return None;
            }
            let entries: &[(&[u8], u64, bool, bool)] = match dir {
                b"" => &[
                    (b"one", 11, false, false),
                    (b"two", 12, false, false),
                    (b"link", 13, true, false),
                    (b"dir", 20, false, true),
                    (b"dlink", 21, true, false),
                ],
                b"dir" => &[(b"child", 22, false, false)],
                _ => return None,
            };
            for &(name, node, is_symlink, is_dir) in entries {
                let mut entry = DirEntry {
                    name: alloc::vec![0; name.len()], name_len: name.len(), size: 1,
                    short_name: None,
                    is_dir, is_symlink, mode: 0o444, dos_attributes: None, mtime: 0,
                    node, mount_idx: 0,
                };
                entry.name[..name.len()].copy_from_slice(name);
                out.push(entry);
            }
            None
        }

        fn readdir_node(
            &self,
            node: u64,
            cookie: u64,
            out: &mut Vec<DirEntry>,
            max: usize,
        ) -> Option<u64> {
            match node {
                2 => self.readdir(b"", cookie, out, max),
                20 => self.readdir(b"dir", cookie, out, max),
                _ => None,
            }
        }

        fn dir_exists(&self, path: &[u8]) -> bool { path.is_empty() }
    }

    #[test]
    fn union_members_follow_reverse_insertion_order_without_sorting() {
        let mut vfs = Vfs::new();
        vfs.add_binding(
            b"stack/",
            super::BindTarget::Server(&FAILING_CREATE_FS),
            super::MountMode::Replace,
        );
        vfs.add_binding(
            b"stack/",
            super::BindTarget::Server(&NODE_FS),
            super::MountMode::Union,
        );

        let mut visited = Vec::new();
        assert_eq!(
            vfs.visit_layers(b"stack/file", 8, &mut |idx, _, _| {
                visited.push(idx);
                false
            }),
            false,
        );
        assert_eq!(visited, [1, 0]);
        assert_eq!(vfs.resolve_create_layer(b"stack/file").0, 1);
        assert_eq!(vfs.resolve_object(b"stack", 8).unwrap().mount_idx, 1);
    }

    /// A bind whose prefix is DEEPER than the mount it overlays must still
    /// resolve. C:\RETROOS is exactly this shape: the boot volume's userland
    /// is bound over a path that already lives inside the mounted C: volume,
    /// so the bind's prefix is the longest match and the alias is the only
    /// binding at that length.
    #[test]
    fn private_mounts_resolve_through_aliases_without_appearing_in_root_listings() {
        let mut vfs = Vfs::new();
        vfs.mount(b"", &ANY_FS);
        vfs.mount(b"private/1/", &ANY_FS);
        vfs.mounts[1].listed = false;
        vfs.bind(b"shell/", b"private/1/RETROOS/DN/", super::MountMode::Replace);
        assert!(vfs.path_exists(b"shell/DN.COM"));
        assert!(vfs.resolve_symlinks(b"private/1/RETROOS/DN/DN.COM", true).is_some());
        vfs.populate_dir_cache(b"");
        let names = &vfs.dir_cache[b"".as_slice()].names;
        assert!(names.contains_key(b"shell".as_slice()));
        assert!(!names.contains_key(b"private".as_slice()));
    }

    #[test]
    fn a_bind_deeper_than_the_mount_it_overlays_resolves() {
        let mut vfs = Vfs::new();
        vfs.mount(b"", &ANY_FS);                   // the Unix root
        vfs.mount(b"home/retroos/", &ANY_FS);      // the C: volume
        vfs.mount(b"bootfs/", &ANY_FS);            // the boot volume
        vfs.bind(b"home/retroos/RETROOS/", b"bootfs/RETROOS/", super::MountMode::Union);

        // The source path resolves directly ...
        assert!(vfs.path_exists(b"bootfs/RETROOS/DN/DN.COM"));
        // ... so the bound path must resolve too. This goes through the
        // parent-by-parent walk, which is what actually broke: naming the
        // bind point composed `bootfs/RETROOS/` with a trailing slash, the
        // backend listed nothing, and the walk failed at `DN`.
        assert!(vfs.path_exists(b"home/retroos/RETROOS/DN/DN.COM"));
    }

    #[test]
    fn union_bind_lists_and_reopens_persistent_files_beside_boot_files() {
        use crate::kernel::fs::fat::{FatFs, VolumeIo, tests::formatted};
        let disk = || {
            let (_, volume) = formatted(fatfs::FatType::Fat12, 2880);
            alloc::boxed::Box::leak(alloc::boxed::Box::new(
                FatFs::new(VolumeIo::new(volume, true)).unwrap()))
        };
        let data = disk();
        let boot = disk();
        for fs in [&*data, &*boot] {
            assert_eq!(fs.mkdir(b"RETROOS"), 0);
        }
        let shipped = boot.create(b"RETROOS/COMMAND.COM").unwrap();
        assert_eq!(boot.write(shipped.handle, 0, b"boot"), 4);
        boot.clunk(shipped.handle);
        let mut vfs = Vfs::new();
        vfs.mount(b"", data);
        vfs.mount(b"bootfs/", boot);
        vfs.mounts[1].access = WriteAccess::None;
        vfs.bind(b"RETROOS/", b"bootfs/RETROOS/", super::MountMode::Union);

        let file = vfs.create_to_handle(b"RETROOS/DN.HIS");
        assert!(file >= 0);
        assert_eq!(vfs.file_table[file as usize].mount_idx, 0);
        let fid = vfs.file_table[file as usize].vnode.handle;
        assert_eq!(data.write(fid, 0, b"saved"), 5);
        vfs.close_handle(file);
        vfs.invalidate_dir_cache();
        let file = vfs.open_to_handle(b"RETROOS/DN.HIS");
        assert!(file >= 0);
        let mut bytes = [0; 5];
        assert_eq!(vfs.read_by_handle(file, &mut bytes), 5);
        assert_eq!(&bytes, b"saved");
        vfs.close_handle(file);
        let file = vfs.open_to_handle(b"RETROOS/COMMAND.COM");
        assert!(file >= 0);
        assert_eq!(vfs.file_table[file as usize].mount_idx, 1);
        assert!(!vfs.file_table[file as usize].writable);
        vfs.close_handle(file);
        assert!(vfs.path_exists(b"RETROOS/DN.HIS"));
        assert!(vfs.path_exists(b"RETROOS/COMMAND.COM"));
        assert_eq!(vfs.create_to_handle(b"RETROOS/COMMAND.COM"), -13);
        assert_eq!(vfs.delete(b"RETROOS/COMMAND.COM"), -30);
        assert_eq!(vfs.delete(b"RETROOS/DN.HIS"), 0);
        assert!(!vfs.path_exists(b"RETROOS/DN.HIS"));
    }

    #[test]
    fn bundled_games_fill_gaps_below_persistent_games() {
        let data = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let bundled = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        assert_eq!(data.mkdir(b"GAMES"), 0);
        for (fs, name) in [(&*data as &dyn Filesystem, b"GAMES/DOOM.EXE".as_slice()),
                            (&*bundled as &dyn Filesystem, b"DOOM.EXE".as_slice()),
                            (&*bundled as &dyn Filesystem, b"DIGGER.EXE".as_slice())] {
            let file = fs.create(name).unwrap();
            fs.clunk(file.handle);
        }
        let mut vfs = Vfs::new();
        vfs.mount(b"dosfs/", data);
        vfs.bind(b"home/retroos/", b"dosfs/", super::MountMode::Replace);
        vfs.mount(b"home/retroos/GAMES/", bundled);
        vfs.bind(b"home/retroos/GAMES/", b"dosfs/GAMES/", super::MountMode::Union);
        assert!(vfs.path_exists(b"home/retroos/GAMES/DIGGER.EXE"));
        let doom = vfs.open_to_handle(b"home/retroos/GAMES/DOOM.EXE");
        assert!(doom >= 0);
        assert_eq!(vfs.file_table[doom as usize].mount_idx, 0);
        vfs.close_handle(doom);

        let empty_data = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let mut empty_vfs = Vfs::new();
        empty_vfs.mount(b"dosfs/", empty_data);
        empty_vfs.bind(b"home/retroos/", b"dosfs/", super::MountMode::Replace);
        empty_vfs.mount(b"home/retroos/GAMES/", bundled);
        empty_vfs.bind(b"home/retroos/GAMES/", b"dosfs/GAMES/", super::MountMode::Union);
        assert!(empty_vfs.path_exists(b"home/retroos/GAMES/DIGGER.EXE"));
    }

    #[test]
    fn adding_a_mount_after_lookup_refreshes_directory_entries() {
        let root = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let host = alloc::boxed::Box::leak(crate::kernel::fs::session::new());
        let file = host.create(b"COMMAND.C").unwrap();
        host.clunk(file.handle);
        let mut vfs = Vfs::new();
        vfs.mount(b"", root);
        assert!(!vfs.path_exists(b"host/COMMAND.C"));
        vfs.mount(b"host/", host);
        assert!(vfs.path_exists(b"host/COMMAND.C"));
        assert!(!vfs.path_exists(b"CONFIG/COMMAND.C"));
        vfs.bind(b"CONFIG/", b"host/", super::MountMode::Replace);
        assert!(vfs.path_exists(b"CONFIG/COMMAND.C"));
    }

    #[test]
    fn replacement_bind_routes_mutations_and_does_not_expose_parent() {
        let mut vfs = Vfs::new();
        vfs.mount(b"", &ANY_FS);
        vfs.mount(b"target/", &FAILING_CREATE_FS);
        vfs.bind(b"alias/", b"target/", super::MountMode::Replace);
        let (index, _, path) = vfs.resolve_create_layer(b"alias/new");
        assert_eq!(index, 1);
        assert_eq!(path, b"new");
        assert!(vfs.resolve_object(b"alias/missing", super::ALIAS_DEPTH).is_none());
        vfs.bind(b"cycle/", b"cycle/", super::MountMode::Replace);
        assert!(vfs.resolve_object(b"cycle/file", super::ALIAS_DEPTH).is_none());
    }

    #[test]
    fn opens_nodes_from_one_vfs_owned_directory_listing() {
        READDIR_CALLS.store(0, Ordering::Relaxed);
        PATH_OPEN_CALLS.store(0, Ordering::Relaxed);
        NODE_OPEN_CALLS.store(0, Ordering::Relaxed);
        let mut vfs = Vfs::new();
        vfs.mount(b"", &NODE_FS);

        assert!(vfs.open_to_handle(b"one") >= 0);
        assert!(vfs.open_to_handle(b"two") >= 0);
        assert_eq!(READDIR_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(PATH_OPEN_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(NODE_OPEN_CALLS.load(Ordering::Relaxed), 2);
        assert_eq!(vfs.cached_child(b"", b"one").unwrap().node, 11);
        assert!(vfs.cached_child(b"", b"ONE").is_none());
    }

    #[test]
    fn vfs_interprets_symlink_content_and_opens_its_target_node() {
        READDIR_CALLS.store(0, Ordering::Relaxed);
        PATH_OPEN_CALLS.store(0, Ordering::Relaxed);
        NODE_OPEN_CALLS.store(0, Ordering::Relaxed);
        let mut vfs = Vfs::new();
        vfs.mount(b"", &NODE_FS);

        let handle = vfs.open_to_handle(b"link");
        assert!(handle >= 0);
        assert_eq!(vfs.file_table[handle as usize].vnode.handle, 11);
        assert_eq!(READDIR_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(PATH_OPEN_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(NODE_OPEN_CALLS.load(Ordering::Relaxed), 1);

        let nested = vfs.open_to_handle(b"dlink/child");
        assert!(nested >= 0);
        assert_eq!(vfs.file_table[nested as usize].vnode.handle, 22);
        assert_eq!(PATH_OPEN_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(vfs.file_ino_by_handle(handle), vfs.stat(b"link", true).unwrap().ino);
        assert_eq!(vfs.file_ino_by_handle(nested), vfs.stat(b"dlink/child", true).unwrap().ino);
    }
}

/// Advisory BSD locks are local to RetroOS; dup/fork share their ownership.
pub fn flock(handle: i32, operation: u32) -> i32 { VFS.lock().flock(handle, operation) }

/// Advisory process locks coordinate RetroOS clients of any VFS backend.
/// They do not acquire locks in other machines or Linux host processes.
pub fn record_lock(handle: i32, owner: i32, kind: Option<crate::kernel::fs::record_locks::Kind>,
    start: u64, end: u64, query: bool) -> Result<Option<crate::kernel::fs::record_locks::Record>, i32> {
    use crate::kernel::fs::record_locks::{FileKey, Kind, Record};
    let mut v = VFS.lock();
    let e = v.file_table.get(handle as usize).filter(|e| e.refcount != 0).ok_or(-9)?;
    if !query && let Some(kind) = kind
        && ((kind == Kind::Read && matches!(e.access, OpenAccess::Write))
            || (kind == Kind::Write && matches!(e.access, OpenAccess::Read))) { return Err(-9); }
    let request = Record { file: FileKey(e.mount_idx, e.ino), owner,
        kind: kind.unwrap_or(Kind::Read), start, end };
    if query { return Ok(v.record_locks.conflict(request)); }
    let rc = v.record_locks.set(request, kind.is_none());
    if rc < 0 { Err(rc) } else { crate::kernel::fs::record_locks::notify_changed(); Ok(None) }
}
pub fn record_lock_origin(handle: i32) -> Result<(u32, u32), i32> {
    let v = VFS.lock();
    let e = v.file_table.get(handle as usize).filter(|e| e.refcount != 0).ok_or(-9)?;
    Ok((e.offset, e.vnode.size))
}
pub fn release_process_locks(handle: i32, owner: i32) {
    let mut v = VFS.lock();
    if let Some(e) = v.file_table.get(handle as usize).filter(|e| e.refcount != 0) {
        let key = crate::kernel::fs::record_locks::FileKey(e.mount_idx, e.ino);
        v.record_locks.release(key, owner);
        crate::kernel::fs::record_locks::notify_changed();
    }
}

pub fn configure_handle_access(handle: i32, access: OpenAccess) -> i32 {
    VFS.lock().configure_open(handle, access, SharePolicy::DenyNone)
}

pub fn set_handle_append(handle: i32, append: bool) -> i32 {
    let mut v = VFS.lock();
    let Some(e) = v.file_table.get_mut(handle as usize).filter(|e| e.refcount != 0) else { return -9; };
    e.append = append;
    0
}

pub fn handle_status_flags(handle: i32) -> i32 {
    let v = VFS.lock();
    let Some(e) = v.file_table.get(handle as usize).filter(|e| e.refcount != 0) else { return -9; };
    let access = match e.access { OpenAccess::Read => 0, OpenAccess::Write => 1, OpenAccess::ReadWrite => 2 };
    access | if e.append { 0x400 } else { 0 }
}

/// Positional writes share file contents and size, but never change fd offsets.
pub fn write_at_by_handle(handle: i32, offset: u32, data: &[u8]) -> i32 {
    with_file_io(handle, data.len(), |file| file.write_at(offset, data)).unwrap_or_else(|error| error)
}
pub fn sync_directory(handle: i32) -> i32 {
    let mut path = [0; DIR_PATH_MAX];
    let Some(n) = dir_handle_path(handle, &mut path) else { return -9; };
    let mut v = VFS.lock();
    let Some(path) = v.resolve_symlinks(&path[..n], true) else { return -2; };
    let Some(object) = v.resolve_object(&path, ALIAS_DEPTH) else { return -2; };
    object.fs.sync()
}

pub fn handle_open_access(handle: i32) -> Option<OpenAccess> {
    let v = VFS.lock();
    v.file_table.get(handle as usize).filter(|e| e.refcount != 0).map(|e| e.access)
}

/// Timestamp changes share namespace resolution and mount write policy.
pub fn set_times(path: &[u8], follow: bool, accessed: Option<u32>, modified: Option<u32>) -> i32 {
    VFS.lock().set_times(path, follow, accessed, modified)
}
pub fn file_path_by_handle(handle: i32) -> Option<Vec<u8>> {
    VFS.lock().handle_path(handle).map(|path| path.to_vec())
}
