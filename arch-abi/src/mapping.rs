//! User mapping addresses and errors.
use crate::page_entry::{Attributes, Backing, EncodingError, Mapping, PageEntry, PhysicalFrame};
#[cfg(not(mapping_extract))]
use crate::page_supply::OwnedPage;

/// A page-aligned user virtual address, independent of the kernel pointer width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserPage(u64);
impl UserPage {
    pub const fn new(address: u64) -> Result<Self, MappingError> {
        if address & 4095 != 0 || !(address < 0xc000_0000
            || address >= 0x0000_0080_0000_0000 && address < 0x0000_8000_0000_0000) {
            return Err(MappingError::InvalidAddress);
        }
        Ok(Self(address))
    }
    pub const fn address(self) -> u64 { self.0 }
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

/// A batch may finish a prefix before needing more backing. Resume at
/// `completed`, not by replaying already-completed replacements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappingFailure {
    pub completed: usize,
    pub error: MappingError,
}


/// The requested guest access to an installed mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access { None, ReadOnly, ReadWrite, CopyOnWrite }

impl Access {
    pub(crate) fn entry(self, page_map: Mapping) -> PageEntry {
        match self {
            Self::None => PageEntry::NoAccess(page_map),
            Self::ReadOnly => PageEntry::ReadOnly(page_map),
            Self::ReadWrite => PageEntry::Writable(page_map),
            Self::CopyOnWrite => PageEntry::CopyOnWrite(page_map),
        }
    }
}

/// Authorization to install a mapping. A PageEntry read from arch is only
/// a snapshot and cannot be used to construct this value.
#[cfg(not(mapping_extract))]
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Install<'a>(PageEntry, core::marker::PhantomData<&'a OwnedPage>);

#[cfg(not(mapping_extract))]
impl<'a> Install<'a> {
    pub const ABSENT: Self = Self(PageEntry::Absent, core::marker::PhantomData);
    pub const INTERCEPTED: Self = Self(PageEntry::Intercepted, core::marker::PhantomData);

    /// Authorize `entry` as given. Backends only (`backend::install`).
    pub(crate) fn new(entry: PageEntry) -> Self {
        Self(entry, core::marker::PhantomData)
    }

    pub fn entry(self) -> PageEntry { self.0 }

    /// Arch retains its own counted reference before the caller releases this one.
    pub fn owned(page: &'a OwnedPage, access: Access, attributes: Attributes) -> Self {
        let backing = Backing::Owned(PhysicalFrame::new(page.number()).expect("valid owned frame"));
        Self(access.entry(Mapping { backing, attributes }), core::marker::PhantomData)
    }

    /// A mapping of a frame the caller keeps alive through all aliases and
    /// forks; removing the mapping releases nothing. The caller also controls
    /// synchronization of guest access to shared RAM.
    pub fn borrowed(frame: PhysicalFrame, access: Access, attributes: Attributes) -> Self {
        Self(access.entry(Mapping { backing: Backing::Borrowed(frame), attributes }),
            core::marker::PhantomData)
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

#[cfg(mapping_extract)]
include!("backend/mapping.rs");
