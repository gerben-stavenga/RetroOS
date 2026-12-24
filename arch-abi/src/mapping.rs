//! User mapping addresses, attributes, requests, and errors.
use crate::page_supply::OwnedPage;

/// 40-bit physical page number, covering 52-bit physical byte addresses.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalFrame([u8; 5]);
impl PhysicalFrame {
    pub const ZERO: Self = Self([0; 5]);
    pub const fn new(page: u64) -> Result<Self, EncodingError> {
        if page >= 0x0000_0100_0000_0000 { return Err(EncodingError::FrameOutOfRange); }
        let b = page.to_le_bytes();
        Ok(Self([b[0], b[1], b[2], b[3], b[4]]))
    }
    pub const fn number(self) -> u64 {
        let b = self.0;
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], 0, 0, 0])
    }
}

/// Executability and raw x86 cache selection, combined with `|`.
/// Effective cache behavior depends on PAT/MTRR configuration.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attributes(u8);
impl Attributes {
    pub const EXECUTABLE: Self = Self(1);
    pub const WRITE_THROUGH: Self = Self(2);
    pub const CACHE_DISABLE: Self = Self(4);
    pub const PAT: Self = Self(8);
    pub const fn with_executable(self, executable: bool) -> Self { Self((self.0 & !1) | executable as u8) }
    pub const fn contains(self, flag: Self) -> bool { self.0 & flag.0 == flag.0 }
}
impl core::ops::BitOr for Attributes {
    type Output = Self;
    fn bitor(self, other: Self) -> Self { Self(self.0 | other.0) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingError {
    InvalidPhysicalWidth,
    FrameOutOfRange,
    InvalidVirtualAddress,
    InvalidEncoding,
}

/// A page-aligned user virtual address, independent of the kernel pointer width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserPage(u64);
/// Maximum pages in a single 2 MiB leaf page-table window (guaranteed to span
/// at most one leaf PT across Legacy 32-bit, PAE, and 64-bit 4-level paging).
pub const PT_WINDOW_PAGES: usize = 512;

impl UserPage {
    pub const fn new(address: u64) -> Result<Self, MappingError> {
        if address & 4095 != 0 || !(address < 0xc000_0000
            || address >= 0x0000_0080_0000_0000 && address < 0x0000_8000_0000_0000) {
            return Err(MappingError::InvalidAddress);
        }
        Ok(Self(address))
    }
    pub const fn address(self) -> u64 { self.0 }
    /// True iff `[self, self + count)` lies within a single 2 MiB leaf PT window.
    pub const fn within_pt_window(self, count: usize) -> bool {
        if count == 0 { return true; }
        let page_in_window = ((self.0 >> 12) as usize) & (PT_WINDOW_PAGES - 1);
        count <= PT_WINDOW_PAGES - page_in_window
    }
    pub fn offset(self, pages: usize) -> Result<Self, MappingError> {
        let bytes = (pages as u64).checked_mul(4096).ok_or(MappingError::InvalidAddress)?;
        let end = self.0.checked_add(bytes).ok_or(MappingError::InvalidAddress)?;
        // A batch must not cross the compatibility kernel's reserved window.
        if self.0 < 0xc000_0000 && end >= 0xc000_0000 { return Err(MappingError::InvalidAddress); }
        Self::new(end)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingError {
    InvalidAddress,
    InvalidFrame,
    Unsupported,
    NeedPages,
    Encoding(EncodingError),
}
impl From<EncodingError> for MappingError {
    fn from(error: EncodingError) -> Self { Self::Encoding(error) }
}

/// The requested guest access to an installed mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access { None, ReadOnly, ReadWrite, CopyOnWrite }

/// Backing frame for a user mapping request.
#[derive(Clone, Copy)]
pub enum MapBacking<'a> {
    /// Refcounted RAM frame; arch retains its own reference before the caller releases this one.
    Owned(&'a OwnedPage),
    /// Caller-owned frame (MMIO, `SharedPages`, `MAP_SHARED`); arch never releases it.
    Borrowed(PhysicalFrame),
}

/// One user page mapping request.
#[derive(Clone, Copy)]
pub struct PageMapping<'a> {
    pub backing: MapBacking<'a>,
    pub access: Access,
    pub attributes: Attributes,
}

impl<'a> PageMapping<'a> {
    pub const fn owned(page: &'a OwnedPage, access: Access, attributes: Attributes) -> Self {
        Self { backing: MapBacking::Owned(page), access, attributes }
    }

    pub const fn borrowed(frame: PhysicalFrame, access: Access, attributes: Attributes) -> Self {
        Self { backing: MapBacking::Borrowed(frame), access, attributes }
    }
}

/// Guest permissions for a range edit. Arch decides how to implement writes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection { None, ReadOnly, ReadWrite }

/// A virtual-range operation. Arch selects and manages the backing frames.
/// Protect and Discard apply to the mapped pages in the range and skip holes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    ReserveZero { access: Protection, executable: bool },
    Protect { access: Protection, executable: bool },
    Discard,
    Intercept,
    Unmap,
}
