use arch_abi::mapping::{Access, Attributes, Edit, MappingError, PhysicalFrame, Protection, UserPage};
use crate::page_entry::{Backing, Mapping, PageEntry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappingFailure {
    pub completed: usize,
    pub error: MappingError,
}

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

fn edit_loop(
    ops: &mut impl EditMappings,
    start: UserPage,
    count: usize,
    operation: Edit,
    zero: PhysicalFrame,
) -> Result<(), MappingFailure> {
    let mut completed = 0;
    while completed < count {
        let page = match start.offset(completed) {
            Ok(p) => p,
            Err(error) => return Err(MappingFailure { completed, error }),
        };
        let (entry, mut run) = match ops.read_run(page, count - completed) {
            Ok(r) => r,
            Err(error) => return Err(MappingFailure { completed, error }),
        };
        let Some(mut page_map) = mapped(entry) else {
            completed += run;
            continue;
        };
        let mut copy = false;
        let next = match operation {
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
            Edit::ReserveZero { .. } | Edit::Intercept | Edit::Unmap => unreachable!(),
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
        let next_entry = match next {
            Access::None => PageEntry::NoAccess(page_map),
            Access::ReadOnly => PageEntry::ReadOnly(page_map),
            Access::ReadWrite => PageEntry::Writable(page_map),
            Access::CopyOnWrite => PageEntry::CopyOnWrite(page_map),
        };
        let result = ops.fill(page, run, next_entry);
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

/// A kernel request's range lies in user space; anything else is a kernel bug.
pub fn assert_user_range(start: UserPage, count: usize) {
    assert!(count == 0 || start.offset(count - 1).is_ok(), "mapping range leaves user space");
}

pub fn edit_range(ops: &mut impl EditMappings, start: UserPage, count: usize,
    operation: Edit, zero: PhysicalFrame,
) -> Result<(), MappingFailure> {
    assert_user_range(start, count);
    if count == 0 { return Ok(()); }
    match operation {
        Edit::ReserveZero { access, executable } => {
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
        Edit::Intercept => return ops.fill(start, count, PageEntry::Intercepted),
        Edit::Unmap => return ops.fill(start, count, PageEntry::Absent),
        Edit::Protect { .. } | Edit::Discard => {}
    }
    edit_loop(ops, start, count, operation, zero)
}
