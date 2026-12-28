//! Software-MMU tests driven through the public arch surface: demand paging at
//! a high (sparse) guest address, per-space isolation across an address-space
//! switch (`Core::activate`, the same primitive the kernel uses), and unmap →
//! demand-zero.

use retroos_arch_interp as arch;
use arch_abi::{Memory as _, UserPage};
use arch_ring0::page_entry::{Attributes, Backing, Mapping, PageEntry, PhysicalFrame};

// These tests initialize and exclusively operate the CPU on the test thread.
fn current_core() -> arch::Interp { arch::Interp::local() }

const HI: usize = 0x4000_0000; // sparse high VA (a flat reservation would never fit)

#[test]
fn execute_reports_supply_without_running_and_after_retiring_pages() {
    use arch_abi::{Core as _, KernelEvent, Regs};
    use arch_abi::page_supply::{PageInput, SUPPLY_CAPACITY};
    init();
    let mut machine = current_core();
    let mut regs = Regs::empty();
    regs.set_ip32(0x1234);
    let io = arch_abi::IoPolicy::deny_all();
    let mut fx = arch_abi::FxState::default();
    let (_, before) = machine.execute(&mut regs, &mut fx, None, &io, core::time::Duration::ZERO);
    assert_eq!(before.needed, machine.supply_pages(PageInput::new()).0);
    assert_eq!(before.returned, 0);
    for index in 0..SUPPLY_CAPACITY * 3 {
        assert_eq!(machine.copy_to(HI as u64 + (index * 4096) as u64, &[1], test_memory::input(5)).0, Some(()));
    }
    machine.free_user_pages();
    let (event, supply) = machine.execute(&mut regs, &mut fx, None, &io, core::time::Duration::ZERO);
    assert!(matches!(event, KernelEvent::Irq));
    assert_eq!(regs.ip32(), 0x1234);
    assert!(supply.returned > SUPPLY_CAPACITY, "retired frames must span multiple batches");
    let mut returned = supply.returned;
    while returned != 0 {
        let (needed, mut pages) = machine.supply_pages(PageInput::new());
        assert_eq!(needed, supply.needed);
        assert_eq!(pages.len(), returned.min(SUPPLY_CAPACITY));
        returned -= pages.len();
        while let Some(page) = pages.take() { test_memory::free_phys_page(arch_ring0::page_number(page)); }
    }
    let (_, after) = machine.execute(&mut regs, &mut fx, None, &io, core::time::Duration::ZERO);
    assert_eq!(after.needed, supply.needed);
    assert_eq!(after.returned, 0);
}



#[test]
fn kernel_owned_shared_pages_are_coherent_across_guest_fork() {
    init();
    let mut machine = current_core();
    let memory = test_memory::alloc_shared_pages(3);
    assert_eq!(memory.as_ptr() as usize % 4096, 0);
    unsafe {
        assert!(core::slice::from_raw_parts(memory.as_ptr(), 3 * 4096).iter().all(|&b| b == 0));
        let start = UserPage::new(HI as u64).unwrap();
        for i in 0..3 {
            let pointer = core::ptr::NonNull::new_unchecked(memory.as_ptr().add(i * 4096));
            let frame = PhysicalFrame::new(test_memory::direct_frame(pointer)).unwrap();
            test_memory::replace_mapping(&mut machine, start.offset(i).unwrap(), PageEntry::Writable(Mapping {
                backing: Backing::Borrowed(frame), attributes: Attributes::EXECUTABLE,
            }), test_memory::input(5)).0.unwrap();
        }
        *memory.as_ptr().add(8197) = 0xC3;
    }
    assert_eq!(arch::mem().read::<u8>(HI + 8197), 0xC3);
    let mut child = arch::AddressSpace::default();
    let mut tables = test_memory::budget::<3>();
    machine.user_fork(&mut child, &mut tables);
    test_memory::free_budget(&mut tables);
    let parent = machine.activate(child);
    arch::mem().write::<u8>(HI + 8197, 0x79);
    assert_eq!(unsafe { *memory.as_ptr().add(8197) }, 0x79);
    machine.free_user_pages();
    let mut child = machine.activate(parent);
    assert_eq!(arch::mem().read::<u8>(HI + 8197), 0x79);
    machine.free_user_pages();
    machine.destroy_space(&mut child);
    assert_eq!(unsafe { *memory.as_ptr().add(8197) }, 0x79);
    unsafe { test_memory::free_shared_pages(memory, 3); }
}

#[test]
fn default_space_does_not_alias_a_suspended_vfork_parent() {
    init();
    let mut machine = current_core();
    arch::mem().write::<u32>(HI, 0xCAFE_BABE);
    // vfork parks the shared image while child exit/exec cleans a fresh space.
    let parent = machine.activate(arch::AddressSpace::default());
    assert_eq!(arch::mem().read::<u32>(HI), 0);
    arch::mem().write::<u32>(HI, 0x1234_5678);
    machine.free_user_pages();
    let mut empty = machine.activate(parent);
    assert_eq!(arch::mem().read::<u32>(HI), 0xCAFE_BABE);
    machine.destroy_space(&mut empty);
}







#[test]
fn page_batches_return_rejected_and_unused_ownership() {
    init();
    let mut machine = current_core();
    let pages = test_memory::input(if cfg!(feature = "kvm") { 3 } else { 2 });
    let numbers = arch_ring0::page_numbers(&pages).to_vec();
    let (needed, pages) = machine.supply_pages(pages);
    assert_eq!(needed, 0);
    assert_eq!(arch_ring0::page_numbers(&pages), numbers.as_slice());
    let at = UserPage::new(HI as u64).unwrap();
    let (result, pages) = unsafe { test_memory::replace_mapping(&mut machine, at, PageEntry::Intercepted, pages) };
    result.unwrap();
    assert_eq!(pages.len(), 1, "only the new table consumes backing");
    let (result, mut pages) = unsafe { test_memory::replace_mapping(&mut machine, at, PageEntry::Absent, pages) };
    result.unwrap();
    assert_eq!(pages.len(), 1, "reusing a table returns all unused backing");
    while let Some(page) = pages.take() { test_memory::free_phys_page(arch_ring0::page_number(page)); }
    machine.free_user_pages();
    // Released table backing is returned as data, not through caller storage.
    let (_, mut retired) = machine.supply_pages(Default::default());
    assert!(!retired.is_empty());
    while let Some(page) = retired.take() { test_memory::free_phys_page(arch_ring0::page_number(page)); }
}

#[test]
fn retired_pages_are_drained_in_bounded_batches() {
    init();
    let mut machine = current_core();
    let mut expected = std::collections::BTreeSet::new();
    for index in 1..=70 {
        let pages = test_memory::input(3);
        let supplied = arch_ring0::page_numbers(&pages).to_vec();
        let page = UserPage::new(index * 0x40_0000).unwrap();
        let (result, mut unused) = unsafe { test_memory::replace_mapping(&mut machine, page, PageEntry::Intercepted, pages) };
        result.unwrap();
        let mut consumed: std::collections::BTreeSet<u64> = supplied.into_iter().collect();
        while let Some(page) = unused.take() {
            consumed.remove(&arch_ring0::owned_frame(&page));
            test_memory::free_phys_page(arch_ring0::page_number(page));
        }
        expected.extend(consumed);
    }
    machine.free_user_pages();
    loop {
        let (needed, mut pages) = machine.supply_pages(Default::default());
        assert_eq!(needed, 0);
        assert!(pages.len() <= arch_abi::page_supply::SUPPLY_CAPACITY);
        if pages.is_empty() { break; }
        while let Some(page) = pages.take() {
            assert!(expected.remove(&arch_ring0::owned_frame(&page)), "retired backing returned exactly once");
            test_memory::free_phys_page(arch_ring0::page_number(page));
        }
    }
    assert!(expected.is_empty());
}


fn init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| { let (base, bytes) = arch::physical_ram();
        unsafe { test_memory::init_direct_ram(base, bytes); }
    });
    unsafe { crate::vcpu::boot_cpu(test_memory::alloc_backed_pages(crate::paging::PAGING_PAGES), test_memory::ownership()); }
    test_memory::refill(&mut current_core());
}

/// A deliberately simple test caller. Core receives ownership metadata and
/// donated frames; it has no dependency on any kernel allocator.
pub mod test_memory {
    use arch_ring0::FrameRegion;
    use arch_abi::page_supply::{FrameOwnership, PageInput};
    use std::sync::{OnceLock, atomic::{AtomicU64, Ordering}};
    struct Pool { view: FrameOwnership, base: usize, bytes: usize, next: AtomicU64 }
    unsafe impl Send for Pool {}
    unsafe impl Sync for Pool {}
    static POOL: OnceLock<Pool> = OnceLock::new();
    pub unsafe fn init_direct_ram(base: *mut u8, bytes: usize) {
        POOL.get_or_init(|| {
            let pages = bytes / 4096;
            let regions = Box::leak(Box::new([FrameRegion { first: 0, end: pages as u64, offset: 0 }]));
            let refs = crate::phys::counter_storage(pages);
            Pool { base: base as usize, bytes, next: AtomicU64::new((vm_abi::IMAGE_LIMIT / 4096) as u64),
                view: FrameOwnership::from_slices(regions, refs, u64::MAX) }
        });
    }
    fn pool() -> &'static Pool { POOL.get().unwrap() }
    pub fn ownership() -> FrameOwnership { pool().view }
    fn alloc_raw_pages(count: usize) -> u64 {
        let p = pool();
        let frame = p.next.fetch_add(count as u64, Ordering::Relaxed);
        assert!((frame as usize + count) * 4096 <= p.bytes);
        unsafe { std::ptr::write_bytes((p.base + frame as usize * 4096) as *mut u8, 0, count * 4096); }
        frame
    }
    pub fn alloc_backed_pages(count: usize) -> u64 {
        let frame = alloc_raw_pages(count);
        for i in 0..count as u64 {
            ownership().acquire(frame + i);
        }
        frame
    }
    pub fn alloc_owned_page() -> arch_abi::page_supply::OwnedPage {
        arch_ring0::owned_page(alloc_backed_pages(1))
    }
    #[cfg(feature = "tcg")]
    pub fn is_shared(frame: u64) -> bool { ownership().references(frame) > 1 }
    pub fn free_phys_page(frame: u64) { ownership().release_shared(frame); }
    pub fn free_phys_contig(frame: u64, count: usize) {
        for page in frame..frame + count as u64 { free_phys_page(page); }
    }
    pub fn budget<const N: usize>() -> [Option<arch_abi::page_supply::OwnedPage>; N] {
        core::array::from_fn(|_| Some(alloc_owned_page()))
    }
    pub fn free_budget<const N: usize>(b: &mut [Option<arch_abi::page_supply::OwnedPage>; N]) {
        for slot in b.iter_mut() {
            if let Some(p) = slot.take() { free_phys_page(arch_ring0::page_number(p)); }
        }
    }
    pub unsafe fn replace_mapping(
        machine: &mut impl arch_abi::Memory, page: arch_abi::UserPage,
        entry: arch_ring0::page_entry::PageEntry, mut pages: PageInput,
    ) -> (Result<(), arch_abi::MappingError>, PageInput) {
        use arch_ring0::page_entry::{Backing, PageEntry};
        use arch_abi::mapping::{Access, Edit, PageMapping};
        let mut tables: [Option<arch_abi::page_supply::OwnedPage>; 3] =
            core::array::from_fn(|_| pages.take());
        let res = match entry {
            PageEntry::Absent => machine.edit_mappings(page, 1, Edit::Unmap, &mut tables),
            PageEntry::Intercepted => machine.edit_mappings(page, 1, Edit::Intercept, &mut tables),
            _ => {
                let (access, m) = match entry {
                    PageEntry::NoAccess(m) => (Access::None, m),
                    PageEntry::ReadOnly(m) => (Access::ReadOnly, m),
                    PageEntry::Writable(m) => (Access::ReadWrite, m),
                    PageEntry::CopyOnWrite(m) => (Access::CopyOnWrite, m),
                    _ => unreachable!(),
                };
                match m.backing {
                    Backing::Owned(frame) => {
                        let owned = arch_ring0::owned_page(frame.number());
                        let mapping = PageMapping::owned(&owned, access, m.attributes);
                        let res = machine.map_pages(page, core::slice::from_ref(&mapping), &mut tables);
                        let _ = arch_ring0::page_number(owned);
                        res
                    }
                    Backing::Borrowed(frame) => {
                        let mapping = PageMapping::borrowed(frame, access, m.attributes);
                        machine.map_pages(page, core::slice::from_ref(&mapping), &mut tables)
                    }
                }
            }
        };
        for slot in tables.iter_mut() {
            if let Some(p) = slot.take() { pages.push(p); }
        }
        (res, pages)
    }

    pub fn input(count: usize) -> PageInput {
        let mut pages = PageInput::new();
        for _ in 0..count {
            pages.push(alloc_owned_page());
        }
        pages
    }
    pub fn refill(machine: &mut impl arch_abi::Memory) {
        let (needed, mut returned) = machine.supply_pages(PageInput::new());
        while let Some(page) = returned.take() { free_phys_page(arch_ring0::page_number(page)); }
        assert_eq!(machine.supply_pages(input(needed)).1.len(), 0);
    }
    pub fn direct_frame(base: std::ptr::NonNull<u8>) -> u64 {
        ((base.as_ptr() as usize - pool().base) / 4096) as u64
    }
    pub fn alloc_shared_pages(count: usize) -> std::ptr::NonNull<u8> {
        let frame = alloc_backed_pages(count);
        std::ptr::NonNull::new((pool().base + frame as usize * 4096) as *mut u8).unwrap()
    }
    pub unsafe fn free_shared_pages(base: std::ptr::NonNull<u8>, count: usize) {
        free_phys_contig(((base.as_ptr() as usize - pool().base) / 4096) as u64, count);
    }
}


#[test]
fn user_page_mut_restores_writable_after_fork_child_exit() {
    init();
    let mut machine = current_core();
    let page = UserPage::new(0xBFFF_8000).unwrap();
    machine.copy_to(page.address(), &0x1234_5678u32.to_le_bytes(), test_memory::input(5));

    let mut child = arch::AddressSpace::default();
    let mut tables = test_memory::budget::<3>();
    machine.user_fork(&mut child, &mut tables);
    test_memory::free_budget(&mut tables);

    // Child exits and releases its user pages, dropping the frame's
    // refcount back to 1 while parent's PDE/PTE are still marked COW (R/O).
    let parent = machine.activate(child);
    machine.free_user_pages();
    let mut child = machine.activate(parent);
    machine.destroy_space(&mut child);

    // Parent resumes and accesses the page writable via user_page_mut().
    let mut budget = test_memory::budget::<4>();
    let res = machine.user_page_mut(page, &mut budget);
    let buf = res.unwrap();
    assert_eq!(&buf[0..4], &0x1234_5678u32.to_le_bytes());
    buf[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    test_memory::free_budget(&mut budget);
    assert_eq!(&machine.user_page(page).unwrap()[0..4], &0xDEAD_BEEFu32.to_le_bytes());
}

/// Code fixtures explicitly request executable backing, as real loaders do.
#[cfg(feature = "kvm")]
pub(crate) fn executable(address: u64) {
    let mut machine = current_core();
    let page = UserPage::new(address & !4095).unwrap();
    use arch_abi::mapping::{Edit, Protection};
    let mut tables = test_memory::budget::<3>();
    machine.edit_mappings(page, 1, Edit::Protect { access: Protection::ReadWrite, executable: true },
        &mut tables).unwrap();
    test_memory::free_budget(&mut tables);
}
