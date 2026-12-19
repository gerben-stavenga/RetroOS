//! Kernel-owned physical pages supplied to arch as owned batches.
#![forbid(unsafe_code)]
use crate::Core;
use super::phys_mm;
use arch_abi::page_supply::{OwnedPage, PageInput, SupplyStatus, SUPPLY_CAPACITY, FAULT_PAGES};
#[thread_local]
static SPARES: core::cell::RefCell<PageInput> = const { core::cell::RefCell::new(PageInput::new()) };

/// End of the user range a program may have mapped, unmapped or protected on
/// its own request. Above it, up to 3 GiB, lie kernel- and arch-provided
/// pages (`elf::USER_STACK_TOP` reservation; arch fixed pages). Arch panics
/// on a kernel mapping request naming its fixed pages, so every
/// program-driven range must be checked against this first.
pub const USER_MAP_END: u64 = 0xBFFF_0000;
const _: () = assert!(USER_MAP_END == super::elf::USER_STACK_TOP as u64);

/// Whether pages `[vpage, vpage + count)` lie below [`USER_MAP_END`].
pub fn user_pages(vpage: usize, count: usize) -> bool {
    vpage.checked_add(count).is_some_and(|end| (end as u64) * 4096 <= USER_MAP_END)
}

fn release(mut pages: PageInput) {
    while let Some(page) = pages.take() { drop(phys_mm::Page::from_owned(page)); }
}

/// Drain retired frames before asking the allocator for more backing.
fn collect<A: arch_abi::Memory>(machine: &mut A) -> usize {
    loop {
        let (needed, returned) = machine.supply_pages(PageInput::new());
        let empty = returned.is_empty();
        release(returned);
        if empty { return needed; }
    }
}

pub fn service<A: arch_abi::Memory>(machine: &mut A) {
    let needed = collect(machine);
    replenish(machine, SupplyStatus { needed, returned: 0 });
}

/// Execution already reports the reserve; only enter arch to transfer pages.
pub fn replenish<A: arch_abi::Memory>(machine: &mut A, status: SupplyStatus) {
    let SupplyStatus { mut needed, mut returned } = status;
    while returned != 0 {
        let (remaining, pages) = machine.supply_pages(PageInput::new());
        assert!(!pages.is_empty() && pages.len() <= returned, "invalid retired-page count");
        returned -= pages.len();
        needed = remaining;
        release(pages);
    }
    if needed == 0 { return; }
    let pages = phys_mm::page_batch(needed);
    assert!(SUPPLY_CAPACITY - needed + pages.len() >= FAULT_PAGES,
        "physical memory exhausted refilling fault reserve");
    let (_, returned) = machine.supply_pages(pages);
    release(returned);
}

/// Each operation owns its input batch and returns the unused frames.
pub fn with_pages<A: Core, R>(machine: &mut A, count: usize,
    operation: impl FnOnce(&mut A, PageInput) -> (R, PageInput)) -> R
{
    let (result, unused) = operation(machine, input_pages(count));
    keep_input(unused);
    collect(machine);
    result
}

fn input_pages(count: usize) -> PageInput {
    assert!(count <= SUPPLY_CAPACITY);
    let mut input = PageInput::new();
    for _ in 0..count {
        let spare = SPARES.borrow_mut().take();
        input.push(spare.unwrap_or_else(|| {
            phys_mm::alloc_phys_page()
                .expect("out of physical memory preparing arch input")
                .into_owned()
        }));
    }
    input
}
fn keep_input(mut unused: PageInput) {
    let mut spares = SPARES.borrow_mut();
    while let Some(page) = unused.take() {
        spares.push(page);
    }
}
pub fn fork<A: Core>(machine: &mut A, child: &mut A::AddressSpace) {
    with_pages(machine, 3, |machine, pages| machine.user_fork(child, pages));
    ensure_ipc(machine);
}

/// Kernel ↔ libOS 4 KiB syscall payload page (outside `arch-abi`'s fixed range).
pub const IPC_VA: u64 = 0xBFFF_8000;

pub fn ensure_ipc<A: Core>(machine: &mut A) {
    let page = UserPage::new(IPC_VA).expect("IPC_VA is a user page");
    if machine.user_page_mut(page, PageInput::new()).0.is_ok() {
        return;
    }
    let private = |machine: &mut A| with_pages(machine, 3, |machine, pages| {
        let (res, unused) = machine.user_page_mut(page, pages);
        (res.is_ok(), unused)
    });
    if !private(machine) {
        reset(machine, (IPC_VA as usize) / arch_abi::PAGE_SIZE, 1);
        assert!(private(machine), "IPC page cannot be made private");
    }
}

/// Copy `out.len()` bytes from `address` in the current address space.
pub fn read<A: Core>(machine: &mut A, address: u64, out: &mut [u8]) -> Result<(), arch_abi::MappingError> {
    let mut done = 0;
    while done < out.len() {
        let at = address.checked_add(done as u64).ok_or(arch_abi::MappingError::InvalidAddress)?;
        let page = UserPage::new(at & !4095)?;
        let offset = (at & 4095) as usize;
        let n = (4096 - offset).min(out.len() - done);
        let bytes = machine.user_page(page)?;
        out[done..done + n].copy_from_slice(&bytes[offset..offset + n]);
        done += n;
    }
    Ok(())
}

/// Copy `data` to `address` in the current address space, privatizing
/// copy-on-write pages as needed.
pub fn write<A: Core>(machine: &mut A, address: u64, data: &[u8]) -> Result<(), arch_abi::MappingError> {
    let mut done = 0;
    while done < data.len() {
        let at = address.checked_add(done as u64).ok_or(arch_abi::MappingError::InvalidAddress)?;
        let page = UserPage::new(at & !4095)?;
        let offset = (at & 4095) as usize;
        let n = (4096 - offset).min(data.len() - done);
        let chunk = &data[done..done + n];
        with_pages(machine, 3, |machine, pages| {
            let (bytes, unused) = machine.user_page_mut(page, pages);
            (bytes.map(|bytes| bytes[offset..offset + n].copy_from_slice(chunk)), unused)
        })?;
        done += n;
    }
    Ok(())
}

/// Direct kernel access to the active address space's 4 KiB IPC page (`IPC_VA`),
/// which must already be privatized via `ensure_ipc`.
pub fn ipc<A: Core>(machine: &mut A) -> &mut [u8; arch_abi::PAGE_SIZE] {
    let page = UserPage::new(IPC_VA).expect("IPC_VA is a user page");
    let (res, _) = machine.user_page_mut(page, PageInput::new());
    res.expect("memory::ipc called before ensure_ipc")
}

/// Install a batch, resuming after the committed prefix if table backing runs out.
pub(crate) fn install<A: Core>(machine: &mut A, mut page: UserPage,
    mut entries: &[Install<'_>],
) -> Result<(), arch_abi::MappingError> {
    while !entries.is_empty() {
        match with_pages(machine, 5, |machine, pages| machine.replace_mappings(page, entries, pages)) {
            Ok(()) => return Ok(()),
            Err(failure) if failure.error == arch_abi::MappingError::NeedPages => {
                page = page.offset(failure.completed)?;
                entries = &entries[failure.completed..];
            }
            Err(failure) => return Err(failure.error),
        }
    }
    Ok(())
}

/// The cache holds a live reference until arch acquires its own.
pub(crate) fn map_cached_private<A: Core>(machine: &mut A, vpage: usize, frame: &OwnedPage,
    writable: bool, executable: bool,
) -> Result<(), arch_abi::MappingError> {
    let access = if writable { Access::CopyOnWrite } else { Access::ReadOnly };
    install(machine, page(vpage), &[Install::owned(frame, access,
        Attributes::default().with_executable(executable))])
}

/// Allocate fresh private physical frames, populate each 4 KiB page via `fill`,
/// and install them into the user address space at `[vpage, vpage + count)`.
pub(crate) fn install_private_pages<A: Core>(
    machine: &mut A,
    vpage: usize,
    count: usize,
    writable: bool,
    executable: bool,
    mut fill: impl FnMut(usize, &mut [u8; 4096]),
) {
    let access = if writable { Access::ReadWrite } else { Access::ReadOnly };
    let attrs = Attributes::default().with_executable(executable);
    let mut buf = [0u8; 4096];
    for i in 0..count {
        buf.fill(0);
        fill(i, &mut buf);
        let frame = phys_mm::alloc_phys_page().expect("out of physical memory installing private page");
        super::platform::write_physical_frame(frame.number(), 0, &buf);
        install(machine, page(vpage + i), &[Install::owned(frame.as_owned(), access, attrs)])
            .expect("cannot install private page");
        // `frame` drops here (2 -> 1), leaving the PTE as the sole owner.
    }
}

/// Install `bytes` (zero-padded to `count` 4 KiB pages) as fresh private pages at `vpage`.
pub(crate) fn install_private_bytes<A: Core>(
    machine: &mut A,
    vpage: usize,
    count: usize,
    bytes: &[u8],
    writable: bool,
    executable: bool,
) {
    install_private_pages(machine, vpage, count, writable, executable, |i, page_buf| {
        let off = i * 4096;
        if off < bytes.len() {
            let n = (bytes.len() - off).min(4096);
            page_buf[..n].copy_from_slice(&bytes[off..off + n]);
        }
    });
}

pub(crate) use super::platform::SharedPages;

/// Map a platform-owned physical view or an intercepted guest aperture.
pub(crate) fn map_physical<A: Core>(machine: &mut A, vpage: usize, count: usize, physical: u64, flags: u64) {
    if count == 0 { return; }
    let start = page(vpage);
    start.offset(count - 1).expect("invalid device mapping range");
    if flags & arch_abi::MAP_MMIO != 0 {
        fill_with(machine, start, count, |machine, start, count, pages|
            machine.fill_mappings(start, count, Install::INTERCEPTED, pages))
            .expect("cannot install intercepted aperture");
        return;
    }
    let region = super::platform::PhysicalView::new(physical, count)
        .expect("physical view overlaps allocator RAM or exceeds address limits");
    let mut attributes = Attributes::EXECUTABLE;
    for (bit, attr) in [(1 << 3, Attributes::WRITE_THROUGH), (1 << 4, Attributes::CACHE_DISABLE), (1 << 7, Attributes::PAT)] {
        if flags & bit != 0 { attributes = attributes | attr; }
    }
    // Bounded batches keep bank switching to one trap/TLB flush per chunk.
    let mut entries = [Install::ABSENT; 64];
    for base in (0..count).step_by(entries.len()) {
        let length = (count - base).min(entries.len());
        for (offset, entry) in entries[..length].iter_mut().enumerate() {
            *entry = region.mapping(base + offset, attributes);
        }
        install(machine, start.offset(base).unwrap(), &entries[..length]).expect("cannot map physical backing");
    }
}

use arch_abi::{UserPage, mapping::{Access, Edit, Install, Protection}, page_entry::Attributes};

fn page(vpage: usize) -> UserPage { UserPage::new((vpage as u64).checked_mul(4096).unwrap()).unwrap() }
/// Provide backing and resume an architecture edit after its committed prefix.
pub(crate) fn edit<A: Core>(machine: &mut A, start: UserPage, count: usize, operation: Edit)
    -> Result<(), arch_abi::MappingError>
{
    fill_with(machine, start, count, |machine, start, count, pages|
        machine.edit_mappings(start, count, operation, pages))
}

/// Discard contents and allow subsequent anonymous writes.
pub fn reset<A: Core>(machine: &mut A, vpage: usize, count: usize) {
    if count == 0 { return; }
    edit(machine, page(vpage), count, Edit::ReserveZero {
        access: Protection::ReadWrite, executable: true,
    }).expect("reset mappings");
}

pub(crate) fn unmap<A: Core>(machine: &mut A, start: UserPage, count: usize)
    -> Result<(), arch_abi::MappingError>
{
    fill_with(machine, start, count, |machine, start, count, pages|
        machine.fill_mappings(start, count, Install::ABSENT, pages))
}

/// Change the permissions of backed pages in the range.
pub fn protect<A: Core>(machine: &mut A, vpage: usize, count: usize, writable: bool, executable: bool) {
    if count == 0 { return; }
    let access = if writable { Protection::ReadWrite } else { Protection::ReadOnly };
    edit(machine, page(vpage), count, Edit::Protect { access, executable })
        .expect("set protection");
}

/// Request aliases; arch owns overlap handling, COW, and frame references.
pub fn alias<A: Core>(machine: &mut A, source: usize, destination: usize, count: usize) {
    if count == 0 || source == destination { return; }
    loop {
        match with_pages(machine, 5, |machine, pages| machine.alias_mappings(page(source), page(destination), count, pages)) {
            Err(arch_abi::MappingError::NeedPages) => continue,
            result => { result.expect("install aliases"); return; }
        }
    }
}

/// Request pairwise swaps; arch preserves both references across replacement.
pub fn swap<A: Core>(machine: &mut A, a: usize, b: usize, count: usize) {
    if count == 0 || a == b { return; }
    loop {
        match with_pages(machine, 5, |machine, pages| machine.swap_mappings(page(a), page(b), count, pages)) {
            Err(arch_abi::MappingError::NeedPages) => continue,
            result => { result.expect("swap mappings"); return; }
        }
    }
}

fn fill_with<A: Core>(machine: &mut A, mut start: UserPage, mut count: usize,
    mut operation: impl FnMut(&mut A, UserPage, usize, PageInput) ->
        (Result<(), arch_abi::MappingFailure>, PageInput),
) -> Result<(), arch_abi::MappingError> {
    if count == 0 { return Ok(()); }
    start.offset(count - 1)?;
    loop {
        match with_pages(machine, 5, |machine, pages| operation(machine, start, count, pages)) {
            Ok(()) => return Ok(()),
            Err(failure) if failure.error == arch_abi::MappingError::NeedPages => {
                count -= failure.completed;
                if count == 0 { return Ok(()); }
                start = start.offset(failure.completed)?;
            }
            Err(failure) => return Err(failure.error),
        }
    }
}

/// Construct the DOS personality's memory, independently of host firmware.
/// A/B are the video aperture; C/E are UMB RAM, D is the EMS frame, and F
/// contains the substitute BIOS ROM. BIOS installation populates its fonts.
pub fn map_dos_memory<A: Core>(machine: &mut A) {
    reset(machine, 0, 0xa0);
    reset(machine, 0, 16);
    reset(machine, 0xa0, 0x60);
    protect(machine, 0xf0, 0x10, false, true);
}

pub fn map_text_screen<A: Core>(machine: &mut A) {
    if let Some(frame) = super::platform::text_frame() { map_physical(machine, 0xb8, 8, frame, 0); }
    else { reset(machine, 0xb8, 8); }
}
