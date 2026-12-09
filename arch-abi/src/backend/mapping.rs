#[cfg(not(mapping_extract))]
use crate::mapping::{Access, Edit, MappingError, MappingFailure, Missing, Protection, UserPage};
#[cfg(not(mapping_extract))]
use crate::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};

/// Backend operations under the paging lock. Copies hold a temporary owned
/// reference until fill retains one for the mapping or returns an error.
pub trait EditMappings {
    fn read_run(&mut self, start: UserPage, maximum: usize) -> Result<(PageEntry, usize), MappingError>;
    fn fill(&mut self, start: UserPage, count: usize, entry: PageEntry) -> Result<(), MappingFailure>;
    fn copy(&mut self, frame: PhysicalFrame) -> Result<PhysicalFrame, MappingError>;
    fn release(&mut self, frame: PhysicalFrame);
}

fn mapped(entry: PageEntry) -> Option<Mapping> {
    match entry {
        PageEntry::NoAccess(mapping) | PageEntry::ReadOnly(mapping)
        | PageEntry::Writable(mapping) | PageEntry::CopyOnWrite(mapping) => Some(mapping),
        _ => None,
    }
}

fn precheck_range(
    ops: &mut impl EditMappings,
    start: UserPage,
    count: usize,
    error: MappingError,
) -> Result<Option<(PageEntry, usize)>, MappingFailure> {
    let mut first_run = None;
    let mut offset = 0;
    while offset < count {
        let page = match start.offset(offset) {
            Ok(p) => p,
            Err(e) => return Err(MappingFailure { completed: 0, error: e }),
        };
        let (entry, run) = match ops.read_run(page, count - offset) {
            Ok(r) => r,
            Err(e) => return Err(MappingFailure { completed: 0, error: e }),
        };
        let valid = if error == MappingError::AlreadyMapped {
            entry == PageEntry::Absent
        } else {
            mapped(entry).is_some()
        };
        if !valid {
            return Err(MappingFailure { completed: 0, error });
        }
        if offset == 0 {
            first_run = Some((entry, run));
        }
        offset += run;
    }
    Ok(first_run)
}

fn edit_loop(
    ops: &mut impl EditMappings,
    start: UserPage,
    count: usize,
    operation: Edit,
    zero: PhysicalFrame,
    mut first_run: Option<(PageEntry, usize)>,
) -> Result<(), MappingFailure> {
    let mut completed = 0;
    while completed < count {
        let page = match start.offset(completed) {
            Ok(p) => p,
            Err(error) => return Err(MappingFailure { completed, error }),
        };
        let (entry, mut run, mut page_map) = if operation == Edit::CommitZero {
            let page_map = Mapping { backing: Backing::Borrowed(zero), attributes: Attributes::EXECUTABLE };
            (PageEntry::CopyOnWrite(page_map), 1, page_map)
        } else {
            let (entry, run) = match first_run.take() {
                Some(run) => run,
                None => match ops.read_run(page, count - completed) {
                    Ok(r) => r,
                    Err(error) => return Err(MappingFailure { completed, error }),
                },
            };
            let Some(page_map) = mapped(entry) else {
                completed += run;
                continue;
            };
            (entry, run, page_map)
        };
        let mut copy = false;
        let next = match operation {
            Edit::CommitZero | Edit::MakePrivate => {
                copy = true;
                Access::ReadWrite
            }
            Edit::Protect { access, executable, .. } => {
                page_map.attributes = page_map.attributes.with_executable(executable);
                copy = access != Protection::ReadWrite
                    && matches!(entry, PageEntry::CopyOnWrite(_))
                    && matches!(page_map.backing, Backing::Borrowed(frame) if frame != zero);
                match access {
                    Protection::None => Access::None,
                    Protection::ReadOnly => Access::ReadOnly,
                    Protection::ReadWrite if matches!(entry, PageEntry::CopyOnWrite(_))
                        || matches!(page_map.backing, Backing::Owned(_)) && !matches!(entry, PageEntry::Writable(_))
                        || page_map.backing.frame() == zero => Access::CopyOnWrite,
                    Protection::ReadWrite => Access::ReadWrite,
                }
            }
            Edit::Discard => {
                page_map.backing = Backing::Borrowed(zero);
                match entry {
                    PageEntry::NoAccess(_) => Access::None,
                    PageEntry::ReadOnly(_) => Access::ReadOnly,
                    _ => Access::CopyOnWrite,
                }
            }
            Edit::ReserveZero { .. } => unreachable!(),
        };
        let owned = if copy {
            run = 1;
            let frame = match ops.copy(page_map.backing.frame()) {
                Ok(f) => f,
                Err(error) => return Err(MappingFailure { completed, error }),
            };
            page_map.backing = Backing::Owned(frame);
            Some(frame)
        } else {
            None
        };
        let result = ops.fill(page, run, next.entry(page_map));
        if let Some(frame) = owned {
            ops.release(frame);
        }
        if let Err(failure) = result {
            return Err(MappingFailure {
                completed: completed + failure.completed,
                error: failure.error,
            });
        }
        completed += run;
    }
    Ok(())
}

pub fn edit_range(ops: &mut impl EditMappings, start: UserPage, count: usize,
    operation: Edit, zero: PhysicalFrame,
) -> Result<(), MappingFailure> {
    if count == 0 { return Ok(()); }
    if let Err(error) = start.offset(count - 1) {
        return Err(MappingFailure { completed: 0, error });
    }
    let check = match operation {
        Edit::ReserveZero { only_if_vacant: true, .. } => Some(MappingError::AlreadyMapped),
        Edit::Protect { missing: Missing::Reject, .. } | Edit::Discard | Edit::MakePrivate =>
            Some(MappingError::InvalidAddress),
        _ => None,
    };
    let first_run = match check {
        Some(error) => precheck_range(ops, start, count, error)?,
        None => None,
    };
    if let Edit::ReserveZero { access, executable, .. } = operation {
        let page_map = Mapping {
            backing: Backing::Borrowed(zero),
            attributes: Attributes::default().with_executable(executable),
        };
        let entry = match access {
            Protection::None => PageEntry::NoAccess(page_map),
            Protection::ReadOnly => PageEntry::ReadOnly(page_map),
            Protection::ReadWrite => PageEntry::CopyOnWrite(page_map),
        };
        return ops.fill(start, count, entry);
    }
    edit_loop(ops, start, count, operation, zero, first_run)
}

/// Internal paging mechanisms used while the backend holds its paging lock.
/// Preparation may consume supplied frames; replacement after preparation must
/// not need more table storage. No operation allocates host/kernel storage.
pub trait Rearrange {
    fn read(&mut self, page: UserPage) -> Result<crate::page_entry::PageEntry, MappingError>;
    fn prepare(&mut self, page: UserPage) -> Result<(), MappingError>;
    fn private_alias(&mut self, page: UserPage) -> Result<(), MappingError>;
    fn replace(&mut self, page: UserPage, entry: crate::page_entry::PageEntry) -> Result<(), MappingError>;
    fn retain(&mut self, entry: crate::page_entry::PageEntry);
    fn release(&mut self, entry: crate::page_entry::PageEntry);
}

fn rearrange_prepare(
    ops: &mut impl Rearrange,
    a: UserPage,
    b: UserPage,
    count: usize,
    swap: bool,
) -> Result<(), MappingError> {
    let mut i = 0;
    while i < count {
        let left = a.offset(i)?;
        ops.prepare(left)?;
        if !swap {
            ops.private_alias(left)?;
        }
        let right = b.offset(i)?;
        ops.prepare(right)?;
        i += 1;
    }
    Ok(())
}

fn rearrange_apply(
    ops: &mut impl Rearrange,
    a: UserPage,
    b: UserPage,
    count: usize,
    swap: bool,
) -> Result<(), MappingError> {
    // Aliases have memmove semantics. Preparing all sources first and copying
    // in this direction preserves the original source snapshot on overlap.
    let mut step = 0;
    while step < count {
        let i = if !swap && b.address() > a.address() { count - 1 - step } else { step };
        let left = a.offset(i)?;
        let right = b.offset(i)?;
        let l = ops.read(left)?;
        if swap {
            let r = ops.read(right)?;
            ops.retain(l);
            ops.retain(r);
            let result = match ops.replace(left, r) {
                Ok(()) => ops.replace(right, l),
                Err(e) => Err(e),
            };
            ops.release(l);
            ops.release(r);
            result?;
        } else {
            ops.replace(right, l)?;
        }
        step += 1;
    }
    Ok(())
}

/// No destination changes occur until preparation succeeds. NeedPages can be
/// retried with more supplied storage: prepared tables and private COW sources
/// persist, but no aliases or swaps have yet been applied.
pub fn rearrange(ops: &mut impl Rearrange, a: UserPage, b: UserPage, count: usize, swap: bool) -> Result<(), MappingError> {
    if count == 0 { return Ok(()); }
    a.offset(count - 1)?;
    b.offset(count - 1)?;
    if a == b { return Ok(()); }
    rearrange_prepare(ops, a, b, count, swap)?;
    rearrange_apply(ops, a, b, count, swap)
}
