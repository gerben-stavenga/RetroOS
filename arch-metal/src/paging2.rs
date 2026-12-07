//! # Paging design
//!
//! ## Address space layout
//!
//! ```text
//! 0x00000000 - 0xBFFFFFFF  User space (3 GB, 3 root entries)
//! 0xC0000000 - 0xC07FFFFF  Recursive page tables (8 MB)
//! 0xC0800000 - 0xC09FFFFF  PML4 region (2 MB, compat mode only)
//! 0xC0A00000 - 0xC0AFFFFF  Low memory (1 MB, VGA/BIOS identity map)
//! 0xC0B00000 - ...         Kernel code/data
//! 512 GiB - 128 TiB        Sparse 64-bit user mappings (PML4[1..256])
//! ```
//!
//! ## Recursive mapping
//!
//! One entry in the root page table points back to itself. This makes
//! the entire page table hierarchy appear as a flat array at 0xC0000000:
//!
//!   `entries[i]` = page table entry for virtual page `i`
//!   `parent_index(i) = PAGE_TABLE_BASE_IDX + i / epp`
//!
//! The recursive entry is the fixed point of parent_index. It divides
//! entries[] into user (below) and kernel (at and above). COW sharing
//! applies only to user entries.
//!
//! All operations — fork, COW, free, fault handling — are generic over
//! entry size and work identically for any paging depth. The formula
//! above is the same for 2-level, 3-level, and 4-level paging. Only
//! epp (entries per page: 1024 for 32-bit, 512 for 64-bit) differs.
//!
//! ## Constant root page
//!
//! The root page table (PD or PDPT) has a stable address in each CPU
//! TLS block. Kernel entries (recursive, PML4 back-pointer, kernel PTs)
//! live in this constant page and are automatically shared by all
//! processes. Only user entries differ per-process.
//!
//! Per-thread storage (`AddressSpace`):
//! - Legacy: 768 saved PD entries (user PD[0..768])
//! - PAE/Compat: 3 saved PDPT entries + CR3 + 255 high PML4 entries
//!
//! Context switch: load thread's user entries into the constant root,
//! then reload CR3 (flushes TLB, re-reads hardware PDPT in PAE).
//!
//! ## Legacy mode (i386, 2-level)
//!
//! ```text
//! PD (constant static page, 1024 entries, 4B each)
//! ├── PD[0..767]   → user PTs (per-process, swapped at ctx switch)
//! ├── PD[768]      → PD (recursive, constant)
//! └── PD[770]      → kernel PT (constant)
//! ```
//!
//! - CR3 = PD phys (constant)
//! - Fork: share_and_copy(PD). Done.
//!
//! ## Compat mode (x86-64, 4-level, 32-bit kernel in compatibility mode)
//!
//! ```text
//! PML4 (constant static page, CR3 points here)
//! └── PML4[0]      → PDPT (constant)
//!
//! PDPT (constant static page)
//! ├── PDPT[0..2]   → user PDs (per-process, swapped at ctx switch)
//! ├── PDPT[3]      → PDPT (recursive, constant)
//! ├── PDPT[4]      → PML4 (back-pointer, constant)
//! └── PDPT[5]      → kernel PT (constant)
//! ```
//!
//! - CR3 = PML4 phys (constant, unless 64-bit process deshares PML4)
//! - Low fork: share_and_copy(PDPT), sharing PDPT[0..2].
//! - High mappings: high_paging walks physical tables through TEMP_PAGE.
//!   Nonpresent markers reserve uniform subtrees; faults expand them lazily.
//!   PML4[1..256] are per-process and COW-shared by fork.
//!
//! ## PAE mode (pre-x86-64, 3-level)
//!
//! Same as compat (constant PDPT, fork share_and_copy), plus one
//! workaround: PAE hardware ignores R/W on PDPT entries, so COW
//! can't be enforced at that level. After fork, deshare PDPT[0..2]
//! immediately (cow_entry each shared PD). This pushes COW enforcement
//! to the PD level where hardware respects R/W.
//!
//! PAE CR3 points to a 32-byte hardware PDPT (separate static mut),
//! updated from the constant PDPT at context switch.
//!
//! ## Fork (all modes)
//!
//! share_and_copy the root (PD for legacy, PDPT for PAE/compat).
//! PAE deshares [0..2].

use core::ops::{Index, IndexMut};

// PAGE_SIZE, LOW_MEM_BASE, and the RawPage blob are part of the
// backend-agnostic contract (`arch-abi`); re-exported so `crate::{
// PAGE_SIZE, LOW_MEM_BASE, RawPage}` keep resolving.
pub use arch_abi::{PAGE_SIZE, RawPage};

/// Recursive mapping base - page tables accessible here (PDPT[0-3], 8MB)
pub const PAGE_TABLE_BASE: usize = 0xC000_0000;

/// Page index where page tables start (PAGE_TABLE_BASE / PAGE_SIZE)
pub use crate::paging_core::PAGE_TABLE_BASE_IDX;

/// Low memory (first 1MB) mapped here for VGA, BIOS, etc. (PDPT[5] first half)
pub use arch_abi::LOW_MEM_BASE;

/// Kernel space starts here (PDPT[5+], after low memory)
pub const KERNEL_BASE: usize = 0xC0B0_0000;

/// Kernel physical load address (must match KERNEL_PHYS in `kernel.ld`).
#[cfg(not(feature = "kvm"))]
pub const KERNEL_PHYS: usize = 0x0010_0000;
#[cfg(feature = "kvm")]
pub const KERNEL_PHYS: usize = arch_abi::vm::IMAGE_PHYSICAL;

/// The kernel heap occupies `[heap_base() .. HEAP_END)` in kernel space. The
/// kernel maps backing explicitly before donating it to its heap allocator.
/// The window itself is a memory-layout fact (the ceiling, and
/// the base = first page past the loader-reserved boot pool), owned here, not
/// allocator policy.
pub const HEAP_END: usize = arch_abi::DEVICE_WINDOW_BASE;

/// VA window for physical framebuffers. Carved off the top of the heap window.
pub use arch_abi::{FB_WINDOW_BASE, FB_WINDOW_END};

static HEAP_LIMIT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(HEAP_END);
static HEAP_LIMIT_FROZEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// First page after the kernel image, including the entire reserved boot pool.
pub fn heap_base() -> usize { crate::boot_mem::end() }

/// Upper bound of the kernel heap window (below permanent boot pages carved
/// downward from `HEAP_END`).
pub fn heap_end() -> usize {
    HEAP_LIMIT.load(core::sync::atomic::Ordering::Acquire)
}

/// Permanently reserve `pages` zeroed kernel pages by carving downward from
/// `heap_end()`, optionally placing one unmapped guard page immediately below
/// the mapping.
///
/// Must run during single-threaded BSP boot before `finish_setup_paging()`
/// freezes `heap_end()`.
pub fn reserve_boot_pages(
    pages: usize,
    guard: bool,
    mut alloc_frame: impl FnMut() -> Option<u64>,
) -> Option<*mut u8> {
    assert!(!HEAP_LIMIT_FROZEN.load(core::sync::atomic::Ordering::Acquire), "heap_end already frozen");
    assert!(pages > 0);
    let top = heap_end() & !(PAGE_SIZE - 1);
    let bytes = pages.checked_mul(PAGE_SIZE)?;
    let va = top.checked_sub(bytes)?;
    let new_limit = if guard { va.checked_sub(PAGE_SIZE)? } else { va };
    if new_limit < heap_base() {
        return None;
    }
    for i in 0..pages {
        let frame = alloc_frame()?;
        map_kernel_page(va / PAGE_SIZE + i, frame, 0);
    }
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes); }
    HEAP_LIMIT.store(new_limit, core::sync::atomic::Ordering::Release);
    Some(va as *mut u8)
}

/// Capacity of the existing initial kernel mapping (image including boot pool).
pub const BOOT_KERNEL_BYTES: usize = 5 * 1024 * 1024;

/// Temporary physical identity window while boot offset segments remain active.
pub const BOOT_IDENTITY_END: usize = 4 * 1024 * 1024;

/// Per-thread saved root page table entries.
///
/// The root page (PD or PDPT) is a constant static page. This struct
/// holds the per-process user entries that get swapped into the constant
/// root at context switch.
///
/// - Legacy: 768 PD entries (user PD[0..768])
/// - PAE/Compat: 3 low PDPT entries, CR3, then PML4[1..256].
///   The high entries fit within the legacy variant's existing 3 KiB storage.
#[repr(C)]
pub union AddressSpace {
    pub(crate) e32: [Entry32; 768],    // Legacy: user PD entries
    pub(crate) e64: [Entry64; 259],      // Low PDPT[0..3], CR3, high PML4[1..256]
}

/// Hardware PDPT for PAE mode (32 bytes, loaded by CPU on CR3 reload).
/// Separate from the constant virtual PDPT page.
#[repr(C, align(32))]
struct HwPdpt([u64; 4]);
#[thread_local]
static mut HW_PDPT: HwPdpt = HwPdpt([0; 4]);

impl Default for AddressSpace {
    fn default() -> Self { AddressSpace::empty() }
}

impl AddressSpace {
    pub const fn empty() -> Self {
        AddressSpace { e32: [Entry32(0); 768] }
    }

    /// Swap user entries between self and the constant root page, then reload CR3.
    /// On return, self holds the old root entries and the constant root has self's former entries.
    pub(crate) fn swap_and_activate(&mut self) {
        let _paging = PagingGuard::lock();
        crate::high_paging::swap(self);
        match cpu_mode() {
            CpuMode::Legacy => {
                if let Entries::E32(e) = entries() {
                    let root = root_base();
                    let user_count = recursive_idx() - root;
                    for i in 0..user_count {
                        unsafe { core::mem::swap(&mut self.e32[i], &mut e[root + i]); }
                    }
                }
            }
            CpuMode::Pae | CpuMode::Compat => {
                if let Entries::E64(e) = entries() {
                    let root = root_base();
                    let user_count = recursive_idx() - root;
                    // Save PML4 phys from live root before swapping
                    let pml4_page = e[root + 4].page();
                    for i in 0..user_count {
                        unsafe { core::mem::swap(&mut self.e64[i], &mut e[root + i]); }
                    }
                    // self.e64[3] now has PML4 phys from before swap; update to live root's
                    unsafe { let _ = replace_entry(&mut self.e64[3], Entry64(pml4_page * PAGE_SIZE as u64)); }
                }
            }
        }
        struct KernelActivateHw;
        impl crate::paging_core::ActivateOps for KernelActivateHw {
            #[inline]
            fn write_cr3(&mut self, cr3: u64) {
                unsafe { crate::x86::write_cr3(cr3 as u32); }
            }
        }
        let core_mode = match cpu_mode() {
            CpuMode::Legacy => crate::paging_core::CoreCpuMode::Legacy,
            CpuMode::Pae => crate::paging_core::CoreCpuMode::Pae,
            CpuMode::Compat => crate::paging_core::CoreCpuMode::Compat,
        };
        let root_pd_phys = current_root_phys();
        let hw_pdpt_vaddr = (&raw const HW_PDPT) as usize;
        let hw_pdpt_phys = physical_page(hw_pdpt_vaddr) * PAGE_SIZE as u64 + (hw_pdpt_vaddr % PAGE_SIZE) as u64;
        let pml4_phys = unsafe { self.e64[3].0 & !(PAGE_SIZE as u64 - 1) };
        let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
        let mut hw = KernelActivateHw;
        let ok = if let Entries::E64(e) = entries() {
            let root = root_base();
            let hw_pdpt_slice = unsafe { core::slice::from_raw_parts_mut((&raw mut HW_PDPT).cast::<u64>(), 4) };
            crate::paging_core::sync_and_load_cr3(
                core_mode,
                &mut e[root..root + 4],
                hw_pdpt_slice,
                phys_bits,
                root_pd_phys,
                hw_pdpt_phys,
                pml4_phys,
                &mut hw,
            )
        } else {
            crate::paging_core::sync_and_load_cr3(
                core_mode,
                &mut [],
                &mut [],
                phys_bits,
                root_pd_phys,
                hw_pdpt_phys,
                pml4_phys,
                &mut hw,
            )
        };
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

// =============================================================================
// Entry types - 32-bit and 64-bit page table entries
// =============================================================================

pub use crate::paging_core::{flags, Entry32, Entry64};

/// Page table entry trait — defines entry format only.
/// Mode-specific constants (ROOT_IDX, USER_ENTRY_LIMIT) are runtime values.
pub trait Entry: Copy + Sized + Default + 'static {
    const ADDR_MASK: u64;

    fn raw(&self) -> u64;
    fn set_raw(&mut self, val: u64);

    fn addr(&self) -> u64 { self.raw() & Self::ADDR_MASK }
    fn page(&self) -> u64 { self.addr() >> 12 }

    fn present(&self) -> bool { self.raw() & flags::PRESENT != 0 }
    /// Hardware R/W bit — does the CPU currently allow writes?
    fn hw_writable(&self) -> bool { self.raw() & flags::READ_WRITE != 0 }
    fn user(&self) -> bool { self.raw() & flags::USER != 0 }
    /// Semantically writable — can become hw_writable via COW
    fn writable(&self) -> bool { self.raw() & flags::SOFT_RO == 0 }

    fn set_flag(&mut self, flag: u64, v: bool) {
        if v { self.set_raw(self.raw() | flag); }
        else { self.set_raw(self.raw() & !flag); }
    }

    #[allow(dead_code)]
    fn set_present(&mut self, v: bool) { self.set_flag(flags::PRESENT, v); }
    fn set_hw_writable(&mut self, v: bool) { self.set_flag(flags::READ_WRITE, v); }
    fn set_user(&mut self, v: bool) { self.set_flag(flags::USER, v); }
    fn set_writable(&mut self, v: bool) { self.set_flag(flags::SOFT_RO, !v); }
    fn set_no_execute(&mut self, v: bool) { if nx_enabled() { self.set_flag(flags::NO_EXECUTE, v); } }

    fn new(page: u64, hw_writable: bool, user: bool) -> Self {
        let mut e = Self::default();
        e.set_raw((page << 12) | flags::PRESENT);
        e.set_hw_writable(hw_writable);
        e.set_user(user);
        e
    }

    /// The verified kernel-half write for this width (`paging_core::KernelWrite*`).
    type KernelWrite: Copy;
    fn kernel_leaf(vpage: usize, raw: u64) -> Option<Self::KernelWrite>;
    fn kernel_table(vpage: usize, table: u64) -> Option<Self::KernelWrite>;
    fn kernel_slot(write: Self::KernelWrite) -> (usize, Self);

    fn share_and_copy_slice<H: crate::paging_core::ShareOps>(src: &mut [Self], dst: &mut [Self], hw: &mut H);
    fn cow_entry_at(entries: &mut [Self], idx: usize);
    fn harden_kernel_slice(
        entries: &mut [Self],
        text_start_page: usize,
        text_end_page: usize,
        rodata_end_page: usize,
        data_start_page: usize,
        data_end_page: usize,
    );
}

/// Replace one hardware entry and return the displaced bits.  The store is
/// deliberately the first ownership-visible operation: writing a recursively
/// mapped page-table page may COW-fault, and the outgoing mapping must remain
/// alive until that store has completed.
#[inline]
#[must_use]
pub(crate) fn replace_entry<E: Entry>(slot: &mut E, incoming: E) -> E {
    let address = slot as *mut E as usize;
    // PAE PTEs are 64 bits even in the 32-bit kernel. Publish live mappings
    // atomically: another CPU's hardware walker must never see a new present
    // bit paired with half of the old physical address. Saved tables and
    // stack snapshots have no concurrent hardware reader.
    let outgoing = if core::mem::size_of::<E>() == 8 && (PAGE_TABLE_BASE..KERNEL_BASE).contains(&address) {
        let old = unsafe { crate::x86::atomic_swap_u64((slot as *mut E).cast::<u64>(), incoming.raw()) };
        let mut outgoing = E::default();
        outgoing.set_raw(old);
        outgoing
    } else { core::mem::replace(slot, incoming) };
    // The kernel portion of each private root is universal. Lower tables are
    // shared already; publish new root entries for the next entry refresh.
    let (root_va, first) = if core::mem::size_of::<E>() == 8 {
        (0xc060_3000usize, 5)
    } else {
        (0xc030_0000usize, 769)
    };
    if (root_va + first * core::mem::size_of::<E>()..root_va + PAGE_SIZE).contains(&address) {
        let index = (address - root_va) / core::mem::size_of::<E>();
        unsafe { publish_kernel_root(index, incoming); }
    }
    outgoing
}

#[inline]
fn owns_frame<E: Entry>(entry: E) -> bool {
    (entry.present() || entry.raw() & flags::NO_ACCESS != 0)
        && entry.raw() & flags::FOREIGN == 0
}

/// Install an already-owned mapping, then release the mapping displaced from
/// the slot.  Fresh frames arrive with one allocator reference; callers which
/// install an alias must retain the incoming mapping first.
#[inline]
pub(crate) fn replace_mapping<E: Entry>(slot: &mut E, incoming: E) {
    let outgoing = replace_entry(slot, incoming);
    if owns_frame(outgoing) {
        crate::memory::release_page(outgoing.page());
    }
}

/// Leaf write for kernel page `vpage`; `USER` is cleared. Panics outside the
/// kernel half (see `paging_core::kernel_leaf_e32`).
fn kernel_leaf<E: Entry>(vpage: usize, raw: u64) -> E::KernelWrite {
    E::kernel_leaf(vpage, raw).expect("kernel leaf write outside the kernel half")
}

/// Supervisor page-table install covering kernel page `vpage`.
fn kernel_table<E: Entry>(vpage: usize, table: u64) -> E::KernelWrite {
    E::kernel_table(vpage, table).expect("kernel table write outside the kernel half")
}

/// Every post-boot store into a kernel slot of `entries[]` goes through here
/// (the one exception is the mode-toggle trampoline, which borrows a user root
/// slot while no user code runs). Returns the displaced entry.
#[must_use]
fn write_kernel<E: Entry>(entries: &mut [E], write: E::KernelWrite) -> E {
    let (index, entry) = E::kernel_slot(write);
    replace_entry(&mut entries[index], entry)
}

/// `write_kernel`, then release the displaced frame if the slot owned it.
fn replace_kernel_mapping<E: Entry>(entries: &mut [E], write: E::KernelWrite) {
    let outgoing = write_kernel(entries, write);
    if owns_frame(outgoing) {
        crate::memory::release_page(outgoing.page());
    }
}

const _: () = {
    use crate::paging_core as core_;
    assert!(core_::LOW_WINDOW_FIRST == arch_abi::LOW_MEM_BASE / PAGE_SIZE);
    assert!(core_::KERNEL_LEAF_FIRST == arch_abi::LOW_MEM_BASE / PAGE_SIZE);
    assert!(core_::LOW_WINDOW_END == KERNEL_BASE / PAGE_SIZE);
    assert!(core_::DEVICE_WINDOW_FIRST == arch_abi::DEVICE_WINDOW_BASE / PAGE_SIZE);
    assert!(core_::DEVICE_WINDOW_END == arch_abi::DEVICE_WINDOW_END / PAGE_SIZE);
    assert!(core_::FB_WINDOW_FIRST == arch_abi::FB_WINDOW_BASE / PAGE_SIZE);
    assert!(core_::FB_WINDOW_END == arch_abi::FB_WINDOW_END / PAGE_SIZE);
    assert!(core_::USB_WINDOW_FIRST == arch_abi::USB_WINDOW_BASE / PAGE_SIZE);
    assert!(core_::USB_WINDOW_END == arch_abi::USB_WINDOW_END / PAGE_SIZE);
    assert!(core_::NUM_ENTRIES == NUM_PAGES);
};

impl Entry for Entry32 {
    const ADDR_MASK: u64 = crate::paging_core::ADDR_MASK_32;
    fn raw(&self) -> u64 { self.0 as u64 }
    fn set_raw(&mut self, val: u64) { self.0 = val as u32; }
    type KernelWrite = crate::paging_core::KernelWrite32;
    fn kernel_leaf(vpage: usize, raw: u64) -> Option<Self::KernelWrite> {
        crate::paging_core::kernel_leaf_e32(vpage, raw as u32)
    }
    fn kernel_table(vpage: usize, table: u64) -> Option<Self::KernelWrite> {
        crate::paging_core::kernel_table_e32(vpage, table)
    }
    fn kernel_slot(write: Self::KernelWrite) -> (usize, Self) { (write.index(), write.entry()) }
    fn share_and_copy_slice<H: crate::paging_core::ShareOps>(src: &mut [Self], dst: &mut [Self], hw: &mut H) {
        crate::paging_core::share_and_copy_e32(src, dst, hw);
    }
    fn cow_entry_at(entries: &mut [Self], idx: usize) {
        let mut hw = KernelLowHw32 { entries };
        crate::paging_core::cow_entry_e32_core(idx, &mut hw);
    }
    fn harden_kernel_slice(
        entries: &mut [Self],
        text_start_page: usize,
        text_end_page: usize,
        rodata_end_page: usize,
        _data_start_page: usize,
        _data_end_page: usize,
    ) {
        let mut hw = KernelTlbHw;
        crate::paging_core::harden_kernel_e32(entries, text_start_page, text_end_page, rodata_end_page, &mut hw);
    }
}

impl Entry for Entry64 {
    const ADDR_MASK: u64 = crate::paging_core::ADDR_MASK_64;
    fn raw(&self) -> u64 { self.0 }
    fn set_raw(&mut self, val: u64) { self.0 = val; }
    type KernelWrite = crate::paging_core::KernelWrite64;
    fn kernel_leaf(vpage: usize, raw: u64) -> Option<Self::KernelWrite> {
        crate::paging_core::kernel_leaf_e64(vpage, raw)
    }
    fn kernel_table(vpage: usize, table: u64) -> Option<Self::KernelWrite> {
        crate::paging_core::kernel_table_e64(vpage, table)
    }
    fn kernel_slot(write: Self::KernelWrite) -> (usize, Self) { (write.index(), write.entry()) }
    fn share_and_copy_slice<H: crate::paging_core::ShareOps>(src: &mut [Self], dst: &mut [Self], hw: &mut H) {
        crate::paging_core::share_and_copy_e64(src, dst, hw);
    }
    fn cow_entry_at(entries: &mut [Self], idx: usize) {
        let mut hw = KernelLowHw64 { entries };
        crate::paging_core::cow_entry_e64_core(idx, &mut hw);
    }
    fn harden_kernel_slice(
        entries: &mut [Self],
        text_start_page: usize,
        text_end_page: usize,
        rodata_end_page: usize,
        data_start_page: usize,
        data_end_page: usize,
    ) {
        let mut hw = KernelTlbHw;
        crate::paging_core::harden_kernel_e64(
            entries,
            text_start_page,
            text_end_page,
            rodata_end_page,
            data_start_page,
            data_end_page,
            nx_enabled(),
            &mut hw,
        );
    }
}

// =============================================================================
// Typed page tables
// =============================================================================

/// Legacy mode page table: 1024 x 32-bit entries = 4KB
#[derive(Clone)]
#[repr(transparent)]
pub struct PageTable32(pub RawPage);

impl Index<usize> for PageTable32 {
    type Output = Entry32;
    fn index(&self, idx: usize) -> &Entry32 { 
        unsafe { &core::mem::transmute::<&PageTable32, &[Entry32; 1024]>(self)[idx] }
    }
}

impl IndexMut<usize> for PageTable32 {
    fn index_mut(&mut self, idx: usize) -> &mut Entry32 { 
        unsafe { &mut core::mem::transmute::<&mut PageTable32, &mut [Entry32; 1024]>(self)[idx] }
    }
}

/// PAE mode page table: 512 x 64-bit entries = 4KB
#[derive(Clone)]
#[repr(transparent)]
pub struct PageTable64(pub RawPage);

impl Index<usize> for PageTable64 {
    type Output = Entry64;
    fn index(&self, idx: usize) -> &Entry64 { 
        unsafe { &core::mem::transmute::<&PageTable64, &[Entry64; 512]>(self)[idx] }
    }
}

impl IndexMut<usize> for PageTable64 {
    fn index_mut(&mut self, idx: usize) -> &mut Entry64 { 
        unsafe { &mut core::mem::transmute::<&mut PageTable64, &mut [Entry64; 512]>(self)[idx] }
    }
}

// =============================================================================
// Private roots and shared lower kernel page tables
// =============================================================================

/// Lower kernel mapping tables, initialized once by the BSP in the boot pool.
/// The private root points to these same frames on every CPU.
#[repr(C)]
struct LegacyPages {
    pt_kernel: PageTable32,
    pt_kernel2: PageTable32,
}
#[repr(C)]
struct PaePages {
    // Bootstrap identity PT for 2..4 MiB; PDPT[4] later becomes the CPU's
    // private PML4 back-pointer without changing this shared table.
    pt_pml4: PageTable64,
    pt_kernel: PageTable64,
    pt_kernel2: PageTable64,
    pt_kernel3: PageTable64,
    trampoline_pd: PageTable64,
    trampoline_pt: PageTable64,
}

// Shared lower tables and mode-toggle hierarchy (six pages in PAE, two in legacy).
static mut KERNEL_PAGES: *mut RawPage = core::ptr::null_mut();

/// Private recursive root: PD in legacy mode, virtual PDPT in PAE/compat.
#[thread_local]
static mut ROOT: RawPage = RawPage([0; PAGE_SIZE]);

// One canonical kernel portion, copied to private roots on kernel entry.
// The lock protects both the snapshot and its generation; it never allocates.
static mut KERNEL_ROOT: *mut RawPage = core::ptr::null_mut();
// Paging transitions involving shared tables are serialized as a whole:
// observe ownership, retain/copy children, publish the private parent, release
// old backing. Atomic reference counts alone cannot order these steps.
// The lock is released before guest execution; different CPUs still run guests
// concurrently. Nested paging operations on the owning CPU share the lock;
// every recursive table access must already be resident and writable.
static PAGING_OWNER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static PAGING_DEPTH: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
pub(crate) struct PagingGuard;
impl PagingGuard {
    pub(crate) fn lock() -> Self {
        use core::sync::atomic::Ordering;
        let owner = crate::smp::current_core_id() + 1;
        if PAGING_DEPTH.get() == 0 {
            while PAGING_OWNER.compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
        }
        PAGING_DEPTH.set(PAGING_DEPTH.get() + 1);
        Self
    }
}
impl Drop for PagingGuard {
    fn drop(&mut self) {
        let depth = PAGING_DEPTH.get() - 1;
        PAGING_DEPTH.set(depth);
        if depth == 0 { PAGING_OWNER.store(0, core::sync::atomic::Ordering::Release); }
    }
}

static KERNEL_ROOT_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static KERNEL_GENERATION: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[thread_local]
static LOCAL_KERNEL_GENERATION: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
struct KernelRootGuard;
impl KernelRootGuard {
    fn lock() -> Self {
        use core::sync::atomic::Ordering;
        while KERNEL_ROOT_LOCK.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for KernelRootGuard {
    fn drop(&mut self) {
        KERNEL_ROOT_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

unsafe fn copy_kernel_root<E: Entry>(destination: *mut RawPage, source: *mut RawPage) {
    let first = if core::mem::size_of::<E>() == 8 { 5 } else { 769 };
    for i in first..entries_per_page::<E>() {
        unsafe { destination.cast::<E>().add(i).write_volatile(source.cast::<E>().add(i).read_volatile()); }
    }
}

unsafe fn register_root<E: Entry>() {
    use core::sync::atomic::Ordering;
    let _guard = KernelRootGuard::lock();
    let mut generation = KERNEL_GENERATION.load(Ordering::Relaxed);
    if generation == 0 {
        unsafe { copy_kernel_root::<E>(KERNEL_ROOT, &raw mut ROOT); }
        generation = 1;
        KERNEL_GENERATION.store(generation, Ordering::Release);
    } else {
        unsafe { copy_kernel_root::<E>(&raw mut ROOT, KERNEL_ROOT); }
    }
    LOCAL_KERNEL_GENERATION.store(generation, Ordering::Relaxed);
}

unsafe fn publish_kernel_root<E: Entry>(index: usize, entry: E) {
    let _guard = KernelRootGuard::lock();
    unsafe { KERNEL_ROOT.cast::<E>().add(index).write_volatile(entry); }
    KERNEL_GENERATION.fetch_add(1, core::sync::atomic::Ordering::Release);
}

/// Refresh the universal kernel portion before entering kernel work.
/// No stale-fault recovery: ownership/allocator handoffs must ensure freshness
/// before accessing reused mappings. Leaf removals also advance the generation;
/// physical allocation remains confined to the owner core.
pub fn refresh_kernel_mappings() {
    use core::sync::atomic::Ordering;
    if LOCAL_KERNEL_GENERATION.load(Ordering::Relaxed) == KERNEL_GENERATION.load(Ordering::Acquire) { return; }
    {
        let _guard = KernelRootGuard::lock();
        unsafe {
            if is_pae() { copy_kernel_root::<Entry64>(&raw mut ROOT, KERNEL_ROOT); }
            else { copy_kernel_root::<Entry32>(&raw mut ROOT, KERNEL_ROOT); }
        }
        LOCAL_KERNEL_GENERATION.store(KERNEL_GENERATION.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    flush_tlb();
}

unsafe fn allocate_kernel_pages(layout: core::alloc::Layout) {
    assert!(unsafe { KERNEL_PAGES.is_null() });
    unsafe {
        KERNEL_ROOT = crate::boot_mem::allocate_bootstrap(core::alloc::Layout::new::<RawPage>())
            .expect("boot pool cannot hold canonical kernel root").cast();
        core::ptr::write_bytes(KERNEL_ROOT, 0, 1);
    }
    let memory = unsafe { crate::boot_mem::allocate_bootstrap(layout) }
        .expect("boot pool cannot hold shared kernel tables");
    unsafe {
        core::ptr::write_bytes(memory, 0, layout.size());
        KERNEL_PAGES = memory.cast();
    }
}

/// PML4 for long mode - shared with PAE via PML4[0] = PDPT
#[thread_local]
pub(crate) static mut PML4: PageTable64 = PageTable64(RawPage([0; PAGE_SIZE]));

/// Set up long mode page tables (call after enable_pae)
/// Sets PML4[0] = PDPT so long mode uses same address space.
/// Replace this CPU's bootstrap PDPT[4] entry with its private PML4
/// back-pointer. The shared bootstrap identity table itself remains unchanged.
pub fn setup_long_mode_tables() {
    // PAE CR3 points at the compact 32-byte hardware PDPT, while long mode
    // needs the full page-sized virtual root (including recursive entries).
    let pdpt_phys = current_root_phys();
    let pml4_phys = physical_page((&raw const PML4) as usize);

    // PML4[0] = PDPT (so long mode uses same mappings)
    unsafe { let _ = replace_entry(&mut PML4[0], Entry64::new(pdpt_phys >> 12, true, true)); }

    // PDPT[4] = PML4 (back-pointer so PML4 is visible in recursive mapping)
    if let Entries::E64(e) = entries() {
        let _ = replace_entry(&mut e[root_base() + 4], Entry64::new(pml4_phys, true, false));
    }
}

/// Adopt private paging state after the AP trampoline enabled the BSP's root.
/// TLS and stacks are already mapped and resident; physical backing may be scattered.
/// Runs with flat segments, initialized GS, and interrupts masked.
pub(crate) fn init_secondary() {
    use core::sync::atomic::Ordering;
    let pae = crate::x86::read_cr4() & crate::x86::cr4::PAE != 0;
    IS_PAE.store(pae, Ordering::Relaxed);
    CPU_MODE.store(u8::from(pae), Ordering::Relaxed);
    // These translations still use the BSP recursive view. No linear-image
    // arithmetic is valid for AP TLS allocated from the ordinary kernel heap.
    let root_page = physical_page((&raw const ROOT) as usize);
    if pae {
        enable_nx();
        enable_wc_pat();
        let hw_va = (&raw const HW_PDPT) as usize;
        let hw_phys = physical_page(hw_va) * PAGE_SIZE as u64 + (hw_va % PAGE_SIZE) as u64;
        let pml4_page = physical_page((&raw const PML4) as usize);
        unsafe {
            register_root::<Entry64>();
            let root = (&raw mut ROOT).cast::<Entry64>();
            root.add(3).write(Entry64::new(root_page, true, false));
            root.add(4).write(Entry64::new(pml4_page, true, false));
            for i in 0..4 { HW_PDPT.0[i] = hardware_pdpte(root.add(i).read()); }
            crate::x86::write_cr3(hw_phys as u32);
        }
    } else {
        unsafe {
            register_root::<Entry32>();
            (&raw mut ROOT).cast::<Entry32>().add(768).write(Entry32::new(root_page, true, false));
            crate::x86::write_cr3((root_page * PAGE_SIZE as u64) as u32);
        }
    }
}

#[cfg(feature = "kvm")]
pub(crate) fn user_memory() -> arch_abi::vm::UserMemory {
    assert!(is_pae(), "KVM supervisor requires PAE");
    arch_abi::vm::UserMemory {
        low_root: physical_page((&raw const ROOT) as usize),
        high_root: physical_page((&raw const PML4) as usize),
        zero_page: physical_page((&raw const crate::ZERO_PAGE) as usize),
    }
}

/// Get the root CR3 value (constant PD/PML4 phys).
/// For legacy: PD phys. For PAE: HW_PDPT phys. For compat: PML4 phys.
#[allow(dead_code)]
pub fn root_cr3() -> u64 {
    match cpu_mode() {
        CpuMode::Legacy => current_root_phys(),
        CpuMode::Pae => {
            let vaddr = (&raw const HW_PDPT) as usize;
            let page = physical_page(vaddr);
            page * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64
        },
        CpuMode::Compat => {
            let pml4_phys = physical_page((&raw const PML4) as usize);
            pml4_phys * PAGE_SIZE as u64
        },
    }
}

/// CR3 for the TARGET mode after a toggle.
/// PAE→compat (want_64=true): PML4 phys
/// compat→PAE (want_64=false): HW_PDPT phys
pub fn toggle_cr3(want_64: bool) -> u32 {
    if want_64 {
        // Target is long/compat mode → CR3 = PML4 phys
        let pml4_phys = physical_page((&raw const PML4) as usize);
        (pml4_phys * PAGE_SIZE as u64) as u32
    } else {
        // Target is PAE → CR3 = HW_PDPT phys
        let vaddr = (&raw const HW_PDPT) as usize;
        let page = physical_page(vaddr);
        (page * PAGE_SIZE as u64 + (vaddr % PAGE_SIZE) as u64) as u32
    }
}

/// Copy constant PDPT[0..4] to the hardware PDPT (PAE only).
/// Sanitizes every bit that is reserved in a 32-bit PAE PDPTE. The virtual
/// root entries are also traversed as PDEs through the recursive mapping, so
/// hardware may set Accessed there; copying the raw entry makes a subsequent
/// MOV CR3 fail its PDPTR check on strict implementations.
fn hardware_pdpte(entry: Entry64) -> u64 {
    crate::paging_core::encode_pae_pdpte(entry.0, crate::x86::cpu_capabilities().physical_address_bits())
        .expect("virtual root has a directory outside the CPU's physical address width")
}

/// Enforce the `USER` bit on virtual `ROOT[0..3]` for the active paging mode:
/// - In 32-bit PAE (`CpuMode::Pae`), `HW_PDPT[3]` has no hardware `USER` bit,
///   so `ROOT[0..3]` MUST have `USER = 0` to block Ring-3 from reading/writing
///   its own page tables via the recursive window `0xC000_0000..0xC05F_FFFF`.
///   Userspace `0x0000_0000..0xBFFF_FFFF` is unaffected because PAE hardware
///   walks `HW_PDPT[0..3]`, not `ROOT[0..3]`.
/// - In 4-level Compat/Long (`CpuMode::Compat`), `ROOT[0..3]` are walked as
///   level-3 PDPTEs for userspace and MUST have `USER = 1` (while `ROOT[3]`
///   has `USER = 0`, blocking the recursive window at level 3).
pub fn sync_hw_pdpt() {
    let core_mode = match cpu_mode() {
        CpuMode::Legacy => return,
        CpuMode::Pae => crate::paging_core::CoreCpuMode::Pae,
        CpuMode::Compat => crate::paging_core::CoreCpuMode::Compat,
    };
    let phys_bits = crate::x86::cpu_capabilities().physical_address_bits();
    if let Entries::E64(e) = entries() {
        let root = root_base();
        let hw_pdpt_slice = unsafe { core::slice::from_raw_parts_mut((&raw mut HW_PDPT).cast::<u64>(), 4) };
        let ok = crate::paging_core::sync_pae_hw_pdpt_core(
            core_mode,
            &mut e[root..root + 4],
            hw_pdpt_slice,
            phys_bits,
        );
        assert!(ok, "virtual root has a directory outside the CPU's physical address width");
    }
}

// =============================================================================
// Paging mode and entries access
// =============================================================================

/// Total number of pages in address space
pub const NUM_PAGES: usize = 1 << 20;  // 1M pages = 4GB

/// CPU paging mode, derived from hardware state
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum CpuMode {
    Legacy,  // 32-bit paging, 4B entries
    Pae,     // PAE paging, 8B entries
    Compat,  // Long mode compat, 8B entries
}

/// Current mode, published by paging setup and the protected/compat toggle.
/// Hardware feature probes and privileged register reads do not belong in
/// recursive page-table walks: the mode only changes at those boundaries.
#[inline]
pub fn cpu_mode() -> CpuMode {
    match CPU_MODE.load(core::sync::atomic::Ordering::Relaxed) {
        0 => CpuMode::Legacy,
        1 => CpuMode::Pae,
        _ => CpuMode::Compat,
    }
}

#[thread_local]
static CPU_MODE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub(crate) fn set_long_mode_active(active: bool) {
    debug_assert!(is_pae());
    CPU_MODE.store(if active { 2 } else { 1 }, core::sync::atomic::Ordering::Relaxed);
}

/// Number of page table levels for current mode
#[inline]
fn levels() -> usize {
    match cpu_mode() {
        CpuMode::Legacy => 2,  // PD → PT
        CpuMode::Pae => 3,     // PDPT → PD → PT
        CpuMode::Compat => 4,  // PML4 → PDPT → PD → PT
    }
}

/// Entries per page for current mode
#[inline]
fn epp() -> usize {
    match cpu_mode() {
        CpuMode::Legacy => 1024,
        CpuMode::Pae | CpuMode::Compat => 512,
    }
}

/// Index of the recursive entry — the fixed point of parent_index.
/// Divides entries[] into user (below) and kernel (at/above).
#[inline]
pub fn recursive_idx() -> usize {
    crate::paging_core::recursive_idx_for_mode(levels(), epp())
}

/// First child of the recursive entry — start of the root page table entries.
#[inline]
pub fn root_base() -> usize {
    crate::paging_core::root_base_for_mode(levels(), epp())
}

/// Page table entries — either 32-bit or 64-bit
pub enum Entries {
    E32(&'static mut [Entry32; NUM_PAGES]),
    E64(&'static mut [Entry64; NUM_PAGES]),
}

/// Get page table entries for current paging mode
#[inline]
pub fn entries() -> Entries {
    unsafe {
        if is_pae() {
            Entries::E64(&mut *(PAGE_TABLE_BASE as *mut [Entry64; NUM_PAGES]))
        } else {
            Entries::E32(&mut *(PAGE_TABLE_BASE as *mut [Entry32; NUM_PAGES]))
        }
    }
}

/// Entry width is fixed once `enable_paging` returns, even while switching
/// between protected and compatibility execution. Safe from any ring.
#[thread_local]
static IS_PAE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Check if using 64-bit entries (PAE or compat). Reads the cache set by
/// `enable_pae` — safe from any ring.
#[inline]
pub fn is_pae() -> bool {
    IS_PAE.load(core::sync::atomic::Ordering::Relaxed)
}

// =============================================================================
// Address space tree snapshot (for corruption detection)
// =============================================================================

/// Stable entry bits: canonical page ID in low 48 bits, stable flags in upper bits.
/// Excludes READ_WRITE (COW-flippable) and ACCESSED/DIRTY (hw-updated).
const STABLE_MASK: u64 = flags::PRESENT | flags::SOFT_RO | flags::WRITE_THROUGH
    | flags::CACHE_DISABLE | flags::USER | flags::NO_EXECUTE;

/// FNV-1a hasher for alloc-free address-space verification.
struct FnvHasher(u64);

impl core::hash::Hasher for FnvHasher {
    fn finish(&self) -> u64 { self.0 }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

fn hash_page_data(va: usize) -> u64 {
    use core::hash::Hasher;
    let mut h = FnvHasher(0xcbf29ce484222325);
    let base = va as *const u64;
    for i in 0..(PAGE_SIZE / 8) {
        h.write_u64(unsafe { *base.add(i) });
    }
    h.finish()
}

fn hash_walk<E: Entry>(ents: &[E], h: &mut FnvHasher) {
    use core::hash::Hasher;
    let root = root_base();
    let user_count = recursive_idx() - root;
    for i in 0..user_count {
        let entry = {
            let _paging = PagingGuard::lock();
            ents[root + i]
        };
        if entry.present() {
            h.write_u16(i as u16);
            hash_node(ents, root + i, h);
        }
    }
}

fn hash_node<E: Entry>(ents: &[E], idx: usize, h: &mut FnvHasher) {
    use core::hash::Hasher;
    let raw = {
        let _paging = PagingGuard::lock();
        ents[idx].raw()
    };
    let is_mmio = raw & (flags::WRITE_THROUGH | flags::CACHE_DISABLE) != 0;
    h.write_u64(raw & STABLE_MASK);
    if is_mmio {
        h.write_u64((raw >> 12) & 0xF_FFFF_FFFF);
    }
    if idx < PAGE_TABLE_BASE_IDX {
        h.write_u8(0);
        if !is_mmio {
            h.write_u64(hash_page_data(idx * PAGE_SIZE));
        }
    } else {
        h.write_u8(1);
        let epp = entries_per_page::<E>();
        let child_base = (idx - PAGE_TABLE_BASE_IDX) * epp;
        for j in 0..epp {
            let child = {
                let _paging = PagingGuard::lock();
                ents[child_base + j]
            };
            if child.present() {
                h.write_u16(j as u16);
                hash_node(ents, child_base + j, h);
            }
        }
    }
}

/// Stream-hash the current user address space without heap allocation.
pub fn hash_address_space() -> u64 {
    use core::hash::Hasher;
    let mut h = FnvHasher(0xcbf29ce484222325);
    match entries() {
        Entries::E32(e) => hash_walk(e, &mut h),
        Entries::E64(e) => hash_walk(e, &mut h),
    }
    h.finish()
}

/// Get page index from virtual address
#[inline]
pub const fn page_idx(vaddr: usize) -> usize {
    vaddr / PAGE_SIZE
}

/// Remove cached aliases from the permanently owned kernel image at ring 0.
pub fn unmap_kernel_image_pages(vaddr: usize, count: usize) {
    assert!(vaddr.is_multiple_of(PAGE_SIZE) && vaddr >= KERNEL_BASE);
    let start = page_idx(vaddr);
    let end = start.checked_add(count).expect("kernel image page range overflow");
    assert!(end <= page_idx(heap_base()));
    let _paging = PagingGuard::lock();
    fn unmap<E: Entry>(entries: &mut [E], start: usize, end: usize) {
        for vpage in start..end { let _ = write_kernel(entries, kernel_leaf::<E>(vpage, 0)); }
    }
    match entries() {
        Entries::E32(e) => unmap(e, start, end),
        Entries::E64(e) => unmap(e, start, end),
    }
    for page in start..end {
        crate::x86::invlpg(page * PAGE_SIZE);
    }
}

/// Return unused heap backing without faulting in absent page tables. The
/// heap retains its virtual range and faults these pages back in on reuse.
pub fn release_heap_pages(addr: usize, bytes: usize) {
    let _mapping = PagingGuard::lock();
    assert!(addr >= heap_base() && addr.checked_add(bytes).is_some_and(|end| end <= heap_end()));
    assert!(addr.is_multiple_of(PAGE_SIZE) && bytes.is_multiple_of(PAGE_SIZE));
    fn present<E: Entry>(entries: &[E], idx: usize) -> bool {
        let parent = parent_index::<E>(idx);
        (parent == idx || present(entries, parent)) && entries[idx].present()
    }
    fn release<E: Entry>(entries: &mut [E], addr: usize, bytes: usize) -> bool {
        let mut changed = false;
        for idx in addr / PAGE_SIZE..(addr + bytes) / PAGE_SIZE {
            if present(entries, idx) {
                replace_kernel_mapping(entries, kernel_leaf::<E>(idx, 0));
                crate::x86::invlpg(idx * PAGE_SIZE);
                changed = true;
            }
        }
        changed
    }
    let changed = match entries() {
        Entries::E32(e) => release(e, addr, bytes),
        Entries::E64(e) => release(e, addr, bytes),
    };
    if changed {
        // Shared lower tables changed even though the root itself did not.
        // Ownership handoff excludes live users of the released pages; the
        // next worker entry must still discard its cached old translations
        // before a new allocation can reuse these virtual addresses.
        KERNEL_GENERATION.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
}

/// Validate boot-owned mapped storage without triggering demand paging.
pub(crate) fn kernel_page_resident(address: usize) -> bool {
    if !(KERNEL_BASE..HEAP_END).contains(&address) { return false; }
    fn present<E: Entry>(entries: &[E], index: usize) -> bool {
        let parent = parent_index::<E>(index);
        (parent == index || present(entries, parent)) && entries[index].present()
    }
    let page = address / PAGE_SIZE;
    match entries() {
        Entries::E32(e) => present(e, page) && e[page].hw_writable(),
        Entries::E64(e) => present(e, page) && e[page].hw_writable(),
    }
}

/// Get physical page number for a virtual address
pub fn physical_page(vaddr: usize) -> u64 {
    let _paging = PagingGuard::lock();
    let idx = page_idx(vaddr);
    match entries() {
        Entries::E32(e) => e[idx].page(),
        Entries::E64(e) => e[idx].page(),
    }
}

/// Get current CR3 value (page directory physical address)
#[allow(dead_code)]
pub fn current_cr3() -> u64 {
    (crate::x86::read_cr3() & !(PAGE_SIZE as u32 - 1)) as u64
}

/// Get current process's virtual root physical address.
/// For legacy/compat: same as CR3.
/// For PAE: read from recursive entry (CR3 points to thread's pdpt, not virtual root).
pub fn current_root_phys() -> u64 {
    if cpu_mode() != CpuMode::Pae {
        return crate::x86::read_cr3() as u64;
    }
    // The virtual root's recursive entry points to itself
    let recursive_slot = recursive_idx() - root_base();
    match entries() {
        Entries::E64(e) => e[root_base() + recursive_slot].page() * PAGE_SIZE as u64,
        Entries::E32(_) => unreachable!(),
    }
}

/// Raw TLB invalidation (CR3 reload). Used internally by paging operations
/// that don't need the PAE PDPT sync.
fn invalidate_tlb() {
    crate::x86::flush_tlb();
}

/// Flush TLB. In PAE mode, also syncs the hardware PDPT
/// before reloading CR3.
pub fn flush_tlb() {
    sync_hw_pdpt();
    crate::x86::flush_tlb();
}

/// Remove identity mapping (call after switching to virtual addresses)
///
/// Clears the first root entry (PD[0] for legacy, PDPT[0] for PAE)
fn remove_identity_mapping<E: Entry>(entries: &mut [E]) {
    let _ = replace_entry(&mut entries[root_base()], E::default());
    flush_tlb();
}

/// Finish paging setup after stack switch
/// - Removes identity mapping
/// - Enables NX if available
/// - Sets up long mode tables if supported
/// - Hardens kernel memory
pub fn finish_setup_paging() {
    match entries() {
        Entries::E32(e) => {
            lib::compact_println!("Paging: Legacy (32-bit)");
            remove_identity_mapping(e);
            harden_kernel(e);
        }
        Entries::E64(e) => {
            lib::compact_println!("Paging: PAE (64-bit entries)");
            let lm = cpu_supports_long_mode();
            if lm {
                lib::compact_println!("CPU supports Long Mode (64-bit)");

                // Set up long mode page tables
                setup_long_mode_tables();
                lib::compact_println!("Long mode tables set up");
            }

            remove_identity_mapping(e);
            lib::compact_println!("Identity mapping removed");

            enable_nx();
            if nx_enabled() {
                lib::compact_println!("NX (No-Execute) protection enabled");
            }

            enable_wc_pat();
            if wc_pat_enabled() {
                lib::compact_println!("PAT: Write-Combining slot enabled (framebuffer)");
            }

            harden_kernel(e);
            invalidate_tlb();
        }
    }
    HEAP_LIMIT_FROZEN.store(true, core::sync::atomic::Ordering::Release);
}

/// Check if CPU supports PAE (CPUID.1:EDX bit 6)
pub fn cpu_supports_pae() -> bool {
    crate::x86::cpu_capabilities().pae()
}

/// Check if CPU supports long mode (CPUID.80000001:EDX bit 29)
pub fn cpu_supports_long_mode() -> bool {
    crate::x86::cpu_capabilities().long_mode()
}

/// Check if CPU supports NX/XD bit (CPUID.80000001:EDX bit 20)
pub fn cpu_supports_nx() -> bool {
    crate::x86::cpu_capabilities().nx()
}

/// Check if CPU supports the Page Attribute Table (CPUID.1:EDX bit 16).
pub fn cpu_supports_pat() -> bool {
    crate::x86::cpu_capabilities().pat()
}

/// Set when `enable_wc_pat` programmed the WC PAT slot. `fbcon` checks this to
/// decide whether the framebuffer can be mapped Write-Combining (else UC).
#[thread_local]
static mut WC_PAT_ENABLED: bool = false;

/// Whether a Write-Combining PAT slot is available (see `flags::WRITE_COMBINE`).
pub fn wc_pat_enabled() -> bool {
    unsafe { WC_PAT_ENABLED }
}

/// Reprogram PAT entry 4 (PAT=1, PCD=0, PWT=0) from its default WB to
/// Write-Combining, so a 4 KB leaf PTE carrying `flags::WRITE_COMBINE` maps WC.
///
/// Entries 0–3 — the PCD/PWT combinations the rest of the kernel relies on for
/// WB / WT / UC- / UC — are left at their reset values, so nothing already
/// mapped changes type. Only pages that explicitly set the PAT bit (the
/// framebuffer) pick up WC. Must run after paging is up and before the
/// framebuffer is mapped (`fbcon::init`).
pub fn enable_wc_pat() {
    if !cpu_supports_pat() {
        return;
    }
    // Reset IA32_PAT = 0x0007_0406_0007_0406 (PA0=WB PA1=WT PA2=UC- PA3=UC,
    // PA4=WB PA5=WT PA6=UC- PA7=UC). Rewrite PA4 (byte 4 = bits 32..39) WB→WC(0x01).
    const PAT_RESET: u64 = 0x0007_0406_0007_0406;
    const PAT_WC: u64 = (PAT_RESET & !(0xFFu64 << 32)) | (0x01u64 << 32);
    unsafe {
        // SDM 11.12.4 cautions to flush around a memory-type change; the FB isn't
        // mapped yet and we only touch an otherwise-unused slot, but flush anyway.
        crate::x86::wbinvd();
        crate::x86::wrmsr(crate::x86::IA32_PAT_MSR, PAT_WC);
        crate::x86::wbinvd();
        crate::x86::flush_tlb();
        WC_PAT_ENABLED = true;
    }
}

/// NX enabled flag (set when EFER.NXE is enabled)
#[thread_local]
static mut NX_ENABLED: bool = false;

/// Check if NX is currently enabled
pub fn nx_enabled() -> bool {
    unsafe { NX_ENABLED }
}

/// Enable NX bit support (sets EFER.NXE)
pub fn enable_nx() {
    if !cpu_supports_nx() || !is_pae() {
        return;  // NX requires PAE or long mode
    }
    unsafe {
        let efer = crate::x86::rdmsr(crate::x86::EFER_MSR);
        crate::x86::wrmsr(crate::x86::EFER_MSR, efer | crate::x86::efer::NXE);
        NX_ENABLED = true;
    }
}

fn boot_phys_page(page: &RawPage) -> u64 {
    let va = page as *const _ as usize;
    ((va - KERNEL_BASE + KERNEL_PHYS) >> 12) as u64
}

fn boot_phys_addr(page: &RawPage) -> u64 {
    boot_phys_page(page) << 12
}

/// Enable legacy paging (32-bit, 2-level)
///
/// PD[0] = identity map first 4MB (uses scratch page, temporary)
/// PD[768] = recursive (0xC0000000 >> 22 = 768)
/// PD[770] = kernel region (0xC0800000 >> 22 = 770)
///   PT[0-511]: PML4 region (0xC0800000-0xC09FFFFF)
///   PT[512-767]: low mem (0xC0A00000-0xC0AFFFFF)
///   PT[768-1023]: kernel (0xC0B00000-0xC0BFFFFF)
pub fn enable_legacy(scratch: &mut PageTable32, kernel_phys: usize, kernel_pages: usize) {
    let root = unsafe { &mut *(&raw mut ROOT).cast::<PageTable32>() };
    let bsp = crate::smp::current_core_id() == 0;
    if bsp { unsafe { allocate_kernel_pages(core::alloc::Layout::new::<LegacyPages>()); } }
    // Identity map first 4MB (1024 pages) using scratch page
    for i in 0..1024 {
        let _ = replace_entry(&mut scratch[i], Entry32::new(i as u64, true, false));
    }

    if bsp {
        let kpages = unsafe { &mut *KERNEL_PAGES.cast::<LegacyPages>() };
        // Map low memory (first 1MB) at LOW_MEM_BASE (0xC0A00000)
        // PT index for 0xC0A00000: (0xC0A00000 >> 12) & 0x3FF = 512
        for i in 0..256 {
            let mut e = Entry32::new(i as u64, true, false);
            // VGA framebuffer (0xA0-0xBF) must be uncacheable
            if (0xA0..0xC0).contains(&i) {
                e.set_raw(e.raw() | flags::CACHE_DISABLE);
            }
            let _ = replace_entry(&mut kpages.pt_kernel[512 + i], e);
        }

        // Map kernel at KERNEL_BASE (0xC0B00000)
        // PT index for 0xC0B00000: (0xC0B00000 >> 12) & 0x3FF = 768
        // Pages past the first 1 MB (PT end) continue in pt_kernel2 (PD[771],
        // 0xC0C00000+) — the embedded bootfs pushes the kernel past 1 MB.
        for i in 0..kernel_pages.min(256 + 1024) {
            let e = Entry32::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
            if i < 256 {
                let _ = replace_entry(&mut kpages.pt_kernel[768 + i], e);
            } else {
                let _ = replace_entry(&mut kpages.pt_kernel2[i - 256], e);
            }
        }

    }
    let kpages = unsafe { &*KERNEL_PAGES.cast::<LegacyPages>() };

    // Setup page directory
    // PD[0] = identity (first 4MB) using scratch
    let _ = replace_entry(&mut root[0], Entry32::new(boot_phys_page(&scratch.0), true, false));

    // PD[768] = recursive (0xC0000000 >> 22 = 768)
    let pd_page = boot_phys_page(&root.0);
    let _ = replace_entry(&mut root[768], Entry32::new(pd_page, true, false));

    // PD[770] = kernel region (0xC0800000 >> 22 = 770)
    let _ = replace_entry(&mut root[770], Entry32::new(boot_phys_page(&kpages.pt_kernel.0), true, false));

    // PD[771] = kernel overflow (0xC0C00000-0xC0FFFFFF)
    let _ = replace_entry(&mut root[771], Entry32::new(boot_phys_page(&kpages.pt_kernel2.0), true, false));

    unsafe {
        register_root::<Entry32>();
        crate::x86::write_cr3(boot_phys_addr(&root.0) as u32);
        let cr0 = crate::x86::read_cr0();
        crate::x86::write_cr0(cr0 | crate::x86::cr0::PG | crate::x86::cr0::WP);
    }
}

/// Enable PAE paging (3-level with 64-bit entries)
///
/// PAE structure: PDPT (4 entries) -> PD (512 entries) -> PT (512 entries)
/// With PDPT[3] = PDPT (recursive), PDPT becomes a 512-entry "virtual PD"
///
/// PDPT[0] = scratch (identity PD and self-referential PT for 0..2 MiB).
/// pt_pml4 temporarily supplies the identity PT for 2..4 MiB.
/// PDPT[3] = PDPT itself (recursive, for 0xC0000000-0xFFFFFFFF)
/// PDPT[4] = pt_pml4 (0xC0800000-0xC09FFFFF, PML4 region)
/// PDPT[5] = pt_kernel (0xC0A00000-0xC0BFFFFF, low mem + kernel)
/// The kernel image including its boot pool may occupy up to BOOT_KERNEL_BYTES.
///
pub fn enable_pae(scratch: &mut PageTable64, kernel_phys: usize, kernel_pages: usize) {
    let root = unsafe { &mut *(&raw mut ROOT).cast::<PageTable64>() };
    let bsp = crate::smp::current_core_id() == 0;
    if bsp { unsafe { allocate_kernel_pages(core::alloc::Layout::new::<PaePages>()); } }
    if bsp {
        let kpages = unsafe { &mut *KERNEL_PAGES.cast::<PaePages>() };
        unsafe extern "fastcall" { fn toggle_prot_compat(new_cr3: u32); }
        let page = (toggle_prot_compat as *const () as usize - KERNEL_BASE + KERNEL_PHYS) / PAGE_SIZE;
        assert!(page + 1 < 512);
        let _ = replace_entry(&mut kpages.trampoline_pt[page], Entry64::new(page as u64, true, false));
        let _ = replace_entry(&mut kpages.trampoline_pt[page + 1], Entry64::new(page as u64 + 1, true, false));
        let _ = replace_entry(&mut kpages.trampoline_pd[0], Entry64::new(boot_phys_page(&kpages.trampoline_pt.0), true, false));
        for i in 0..512 {
            let _ = replace_entry(&mut kpages.pt_pml4[i], Entry64::new((512 + i) as u64, true, false));
        }

        // Map low memory (first 1MB) at LOW_MEM_BASE (0xC0A00000)
        // PT index 0-255 maps physical 0x00000000-0x000FFFFF
        for i in 0..256 {
            let mut e = Entry64::new(i as u64, true, false);
            if (0xA0..0xC0).contains(&i) {
                e.set_raw(e.raw() | flags::CACHE_DISABLE);
            }
            let _ = replace_entry(&mut kpages.pt_kernel[i], e);
        }

        // Map kernel at KERNEL_BASE (0xC0B00000)
        // PT index 256-511 maps kernel (up to 1MB); pages past that continue in
        // pt_kernel2/pt_kernel3 (PDPT[6]/[7], 0xC0C00000+, 2MB per table) — the
        // embedded bootfs pushes the kernel past 1 MB.
        for i in 0..kernel_pages.min(256 + 1024) {
            let e = Entry64::new((kernel_phys / PAGE_SIZE + i) as u64, true, false);
            if i < 256 {
                let _ = replace_entry(&mut kpages.pt_kernel[256 + i], e);
            } else if i < 256 + 512 {
                let _ = replace_entry(&mut kpages.pt_kernel2[i - 256], e);
            } else {
                let _ = replace_entry(&mut kpages.pt_kernel3[i - 256 - 512], e);
            }
        }

    }
    let kpages = unsafe { &*KERNEL_PAGES.cast::<PaePages>() };
    // Private scratch maps 0..2 MiB; the shared bootstrap PT maps 2..4 MiB.
    let scratch_page = boot_phys_page(&scratch.0);
    let _ = replace_entry(&mut scratch[0], Entry64::new(scratch_page, true, false));
    let _ = replace_entry(&mut scratch[1], Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false));
    for i in 2..512 {
        let _ = replace_entry(&mut scratch[i], Entry64::new(i as u64, true, false));
    }
    // Setup PDPT (virtual root — has R/W bits for COW tracking)
    let _ = replace_entry(&mut root[0], Entry64::new(boot_phys_page(&scratch.0), true, false));
    let pdpt_page = boot_phys_page(&root.0);
    let _ = replace_entry(&mut root[3], Entry64::new(pdpt_page, true, false));
    let _ = replace_entry(&mut root[4], Entry64::new(boot_phys_page(&kpages.pt_pml4.0), true, false));
    let _ = replace_entry(&mut root[5], Entry64::new(boot_phys_page(&kpages.pt_kernel.0), true, false));
    let _ = replace_entry(&mut root[6], Entry64::new(boot_phys_page(&kpages.pt_kernel2.0), true, false));
    let _ = replace_entry(&mut root[7], Entry64::new(boot_phys_page(&kpages.pt_kernel3.0), true, false));

    // The hardware PAE PDPT has a stricter format than the virtual root:
    // bits 1 (R/W) and 2 (U/S) are reserved in PDPTEs. Keep the full entries
    // in the recursively mapped virtual root for software/COW bookkeeping,
    // but load CR3 with the dedicated 32-byte hardware PDPT from the start.
    // QEMU accepts those reserved bits in a CR3-loaded PDPT; real CPUs need
    // them clear and can fault before the first post-paging instruction.
    unsafe { register_root::<Entry64>(); }
    for i in 0..4 {
        unsafe { HW_PDPT.0[i] = hardware_pdpte(root[i]); }
    }
    let hw_pdpt_va = (&raw const HW_PDPT) as usize;
    let hw_pdpt_phys = hw_pdpt_va - KERNEL_BASE + KERNEL_PHYS;
    let cr4 = crate::x86::read_cr4();
    unsafe {
        crate::x86::write_cr4(cr4 | crate::x86::cr4::PAE);
        crate::x86::write_cr3(hw_pdpt_phys as u32);
        let cr0 = crate::x86::read_cr0();
        crate::x86::write_cr0(cr0 | crate::x86::cr0::PG | crate::x86::cr0::WP);
    }
    IS_PAE.store(true, core::sync::atomic::Ordering::Relaxed);
    CPU_MODE.store(1, core::sync::atomic::Ordering::Relaxed);
}

/// Read firmware before the heap exists. Borrow one ROM alias PTE, restoring it
/// after each copy; no physical storage or extra identity mapping is required.
/// BSP boot only, ring 0, IRQs off, before entering the runtime.
pub(crate) fn read_boot_physical(mut physical: u64, mut out: &mut [u8]) -> bool {
    assert!(!crate::x86::interrupts_enabled());
    fn copy<E: Entry>(entries: &mut [E], physical: u64, out: &mut [u8]) -> bool {
        let base = physical & !4095;
        if base & !E::ADDR_MASK != 0 { return false; }
        let window = LOW_MEM_BASE + 0xff000;
        let slot = &raw mut entries[window / PAGE_SIZE];
        // The CPU page walker observes the temporary store even though Rust
        // only sees the original value restored. These stores must be volatile.
        let old = unsafe { slot.read_volatile() };
        unsafe { slot.write_volatile(E::new(base >> 12, false, false)); }
        crate::x86::invlpg(window);
        unsafe { core::ptr::copy_nonoverlapping((window + (physical as usize & 4095)) as *const u8, out.as_mut_ptr(), out.len()); }
        unsafe { slot.write_volatile(old); }
        crate::x86::invlpg(window);
        true
    }
    if physical.checked_add(out.len() as u64).is_none() { return false; }
    while !out.is_empty() {
        let count = out.len().min(PAGE_SIZE - (physical as usize & 4095));
        let ok = match entries() {
            Entries::E32(e) => copy(e, physical, &mut out[..count]),
            Entries::E64(e) => copy(e, physical, &mut out[..count]),
        };
        if !ok { return false; }
        physical += count as u64;
        out = &mut out[count..];
    }
    true
}

/// Map the startup sender's APIC without using the heap or frame allocator.
/// AP stacks/TLS have priority: this consumes only the finished pool's tail.
#[cfg(not(feature = "kvm"))]
pub(crate) fn map_boot_mmio(va: usize, phys: u64) -> bool {
    fn map<E: Entry>(entries: &mut [E], va: usize, phys: u64) -> bool {
        let page = va / PAGE_SIZE;
        let parent = parent_index::<E>(page);
        if !entries[parent].present() {
            let Ok(table) = crate::boot_mem::allocate_permanent(core::alloc::Layout::new::<RawPage>()) else { return false; };
            unsafe { core::ptr::write_bytes(table, 0, PAGE_SIZE); }
            let physical = (table as usize - KERNEL_BASE + KERNEL_PHYS) / PAGE_SIZE;
            let _ = write_kernel(entries, kernel_table::<E>(page, physical as u64));
            flush_tlb();
        }
        let mut entry = E::new(phys / PAGE_SIZE as u64, true, false);
        entry.set_raw(entry.raw() | flags::CACHE_DISABLE);
        let _ = write_kernel(entries, kernel_leaf::<E>(page, entry.raw()));
        true
    }
    let mapped = match entries() {
        Entries::E32(e) => map(e, va, phys),
        Entries::E64(e) => map(e, va, phys),
    };
    if mapped { flush_tlb(); }
    mapped
}

/// Ensure the recursive page-table view can represent a kernel virtual range.
pub fn prepare_kernel_mapping(vpage_start: usize, count: usize, table: u64) -> bool {
    let _paging = PagingGuard::lock();
    let end = vpage_start.checked_add(count).expect("kernel mapping range overflow");
    assert!(end <= NUM_PAGES, "kernel mapping range outside page tables");
    match entries() {
        Entries::E32(entries) => prepare_kernel_mapping_entries(entries, vpage_start, count, table),
        Entries::E64(entries) => prepare_kernel_mapping_entries(entries, vpage_start, count, table),
    }
}

fn prepare_kernel_mapping_entries<E: Entry>(entries: &mut [E], vpage_start: usize, count: usize, table: u64) -> bool {
    let mut changed = false;
    for vpage in vpage_start..vpage_start + count {
        let parent = parent_index::<E>(vpage);
        assert!(parent < NUM_PAGES, "kernel mapping parent outside page tables");
        if !entries[parent].present() {
            assert!(!changed, "kernel range needs more than one supplied table");
            let saved = temp_swap(table);
            unsafe { core::ptr::write_bytes((&raw mut TEMP_PAGE).cast::<u8>(), 0, PAGE_SIZE); }
            let _ = temp_swap(saved);
            let _ = write_kernel(entries, kernel_table::<E>(vpage, table));
            changed = true;
        }
    }
    if changed {
        flush_tlb();
    }
    changed
}

/// Map externally owned physical pages writable into the fixed kernel aperture.
/// Writes must reach the original RAM directly, without copy-on-write.
///
/// The caller must have prepared the parent page table. All entries are
/// installed before one TLB flush, so a multi-page aperture remap does not
/// flush once per page.
pub(crate) fn map_kernel_foreign_range(
    vpage_start: usize,
    ppage_start: u64,
    count: usize,
) -> bool {
    let _paging = PagingGuard::lock();
    match vpage_start.checked_add(count) {
        Some(end) if end <= NUM_PAGES => {}
        _ => return false,
    }
    let ppage_end = match ppage_start.checked_add(count as u64) {
        Some(end) => end,
        None => return false,
    };
    if (!is_pae() && ppage_end > (1 << 20)) || ppage_end > (1 << 40) {
        return false;
    }

    fn map<E: Entry>(entries: &mut [E], vpage_start: usize, ppage_start: u64, count: usize) {
        for i in 0..count {
            assert!(entries[parent_index::<E>(vpage_start + i)].present());
            let mut entry = E::new(ppage_start + i as u64, true, false);
            entry.set_no_execute(true);
            entry.set_raw(entry.raw() | flags::FOREIGN);
            replace_kernel_mapping(entries, kernel_leaf::<E>(vpage_start + i, entry.raw()));
        }
    }
    match entries() {
        Entries::E32(entries) => map(entries, vpage_start, ppage_start, count),
        Entries::E64(entries) => map(entries, vpage_start, ppage_start, count),
    }
    flush_tlb();
    true
}

/// Enable paging with auto-detected mode
/// scratch is used for identity mapping (temporary, can be reused after remove_identity_mapping)
pub fn enable_paging(scratch: *mut RawPage, kernel_phys: usize, kernel_pages: usize) {
    // The kernel mapping covers 0xC0B00000-0xC0FFFFFF (PDE[770]'s last 1 MB
    // + the pt_kernel2/3 overflow tables = 5 MB, 1280 pages). Anything beyond
    // gets silently truncated by the `.min()` in enable_legacy/enable_pae and
    // page-faults at runtime. Trip a clear assert before that happens.
    assert!(kernel_pages <= BOOT_KERNEL_BYTES / PAGE_SIZE,
        "kernel too large: {} pages (>{} pages = 5 MB). Either shrink the \
         kernel or extend the mapping in enable_legacy/enable_pae with more \
         overflow page tables (PDE[772]+).",
        kernel_pages, 256 + 1024);
    // Note: physical_page() not available until page tables are set up
    if !cpu_supports_pae() {
        let scratch32 = unsafe { &mut *(scratch as *mut PageTable32) };
        enable_legacy(scratch32, kernel_phys, kernel_pages);
    } else {
        let scratch64 = unsafe { &mut *(scratch as *mut PageTable64) };
        enable_pae(scratch64, kernel_phys, kernel_pages);
    }
}

// =============================================================================
// Temporary mapping for fork operations
// =============================================================================

/// Page-aligned BSS page whose PTE is repurposed to map arbitrary physical
/// pages. Callers access it via `&mut TEMP_PAGE` after temp_swap.
#[thread_local]
pub(crate) static mut TEMP_PAGE: RawPage = RawPage([0; PAGE_SIZE]);

/// Map a physical page at the temp mapping address. Returns the page
/// that was previously mapped (pass back to restore).
#[must_use]
pub fn temp_swap(page: u64) -> u64 {
    let vpage = (&raw const TEMP_PAGE as usize) / PAGE_SIZE;
    let old_page = unsafe {
        if is_pae() {
            let entries = PAGE_TABLE_BASE as *mut Entry64;
            let (index, entry) = Entry64::kernel_slot(kernel_leaf::<Entry64>(vpage, Entry64::new(page, true, false).raw()));
            replace_entry(&mut *entries.add(index), entry).page()
        } else {
            let entries = PAGE_TABLE_BASE as *mut Entry32;
            let (index, entry) = Entry32::kernel_slot(kernel_leaf::<Entry32>(vpage, Entry32::new(page, true, false).raw()));
            replace_entry(&mut *entries.add(index), entry).page()
        }
    };
    // Only TEMP_PAGE's leaf changed. Reloading CR3 here discarded every
    // translation for each temporary frame access, including each PTE read
    // in high-address page-table walks.
    crate::x86::invlpg(vpage * PAGE_SIZE);
    old_page
}

/// Allocate a fresh physical page and map it at the temp VA.
/// Returns the saved page (pass to temp_swap to restore and get the new page back).
#[must_use]
fn fresh_temp_page() -> u64 {
    temp_swap(crate::memory::take_page().expect("mapping has no supplied backing page"))
}

/// Get entries per page for an Entry type
pub const fn entries_per_page<E: Entry>() -> usize {
    PAGE_SIZE / core::mem::size_of::<E>()
}

/// Parent index in entries[] for a given entry index.
/// For a leaf page, this gives the PDE. For a PDE, the PDPTE. Etc.
/// This is the fundamental recursive mapping navigation:
///   parent(idx) = PAGE_TABLE_BASE_IDX + idx / entries_per_page
#[inline]
pub fn parent_index<E: Entry>(idx: usize) -> usize {
    crate::paging_core::parent_index_for_epp(idx, entries_per_page::<E>())
}

/// Alias: PDE index for a leaf page
#[inline]
#[allow(dead_code)]
pub fn pde_index<E: Entry>(page: usize) -> usize {
    parent_index::<E>(page)
}

// =============================================================================
// Lazy COW fork
// =============================================================================

/// Fork the current address space using lazy copy-on-write.
///
/// share_and_copy's the root page table. All child page tables are shared
/// read-only. Returns the new root's physical page number.
/// Fork the current address space (COW).
/// Marks parent user entries R/O, increments ref counts, and fills
/// `child_root` with the child's user root entries.
pub(crate) fn fork_current(child_root: &mut AddressSpace) {
    let _paging = PagingGuard::lock();
    crate::high_paging::fork(child_root);
    match entries() {
        Entries::E32(e) => {
            let mut hw = KernelLowHw32 { entries: e };
            unsafe { crate::paging_core::fork_e32_core(&mut child_root.e32[..768], &mut hw); }
        }
        Entries::E64(e) => {
            let is_pae_mode = cpu_mode() == CpuMode::Pae;
            let mut hw = KernelLowHw64 { entries: e };
            unsafe { crate::paging_core::fork_e64_core(is_pae_mode, &mut child_root.e64[..3], &mut hw); }
        }
    }
}

// =============================================================================
// COW fault handling & recursive teardown (hardware adapters for `paging_core`)
// =============================================================================

/// Hardware/memory adapter implementing `paging_core::ShareOps`.
struct KernelPagingHw;

impl crate::paging_core::ShareOps for KernelPagingHw {
    #[inline]
    fn inc_shared_count(&mut self, page: u64) {
        crate::memory::inc_shared_count(page);
    }
}

/// Hardware TLB adapter implementing `paging_core::TlbOps`.
struct KernelTlbHw;

impl crate::paging_core::TlbOps for KernelTlbHw {
    #[inline]
    fn invalidate_tlb(&mut self) {
        invalidate_tlb();
    }
}

#[inline]
pub(crate) fn copy_phys_page(src: u64, dst: u64) {
    let scratch = &raw mut crate::SCRATCH;
    let saved = temp_swap(src);
    unsafe { core::ptr::copy_nonoverlapping(
        (&raw const TEMP_PAGE).cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap(dst);
    unsafe { core::ptr::copy_nonoverlapping(
        scratch.cast::<u8>(), (&raw mut TEMP_PAGE).cast::<u8>(), PAGE_SIZE); }
    let _ = temp_swap(saved);
}

struct LowPfHw32<'a> {
    entries: &'a mut [Entry32],
    supply_ops: crate::memory::MetalSupplyOps,
}

impl arch_abi::page_supply::SupplyMemOps for LowPfHw32<'_> {
    fn read_link(&self, page: u64) -> u64 { self.supply_ops.read_link(page) }
    fn write_link(&mut self, page: u64, next: u64) { self.supply_ops.write_link(page, next); }
    fn acquire(&mut self, page: u64) { self.supply_ops.acquire(page); }
    fn release_shared(&mut self, page: u64) -> bool { self.supply_ops.release_shared(page) }
}

impl crate::pf_core::LowPfOps32 for LowPfHw32<'_> {
    fn read_entry(&self, idx: usize) -> u32 { self.entries[idx].0 }
    fn write_entry(&mut self, idx: usize, raw: u32) { self.entries[idx] = Entry32(raw); }
    fn replace_mapping(&mut self, idx: usize, raw: u32) { replace_mapping(&mut self.entries[idx], Entry32(raw)); }
    fn get_ref_count(&self, page: u64) -> crate::memory::RefCount {
        unsafe { self.supply_ops.0.references(page) }
    }
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) { copy_phys_page(src_page, dst_page); }
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        let saved = temp_swap(old_phys);
        let src = unsafe {
            let tp = &raw mut TEMP_PAGE;
            core::slice::from_raw_parts_mut((*tp).0.as_mut_ptr() as *mut Entry32, 1024)
        };
        let mut hw = KernelPagingHw;
        crate::paging_core::share_and_copy_e32(src, &mut self.entries[child_base..child_base + 1024], &mut hw);
        let _ = temp_swap(saved);
    }
    fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    fn flush_tlb(&mut self) { flush_tlb(); }
}

struct LowPfHw64<'a> {
    entries: &'a mut [Entry64],
    supply_ops: crate::memory::MetalSupplyOps,
}

impl arch_abi::page_supply::SupplyMemOps for LowPfHw64<'_> {
    fn read_link(&self, page: u64) -> u64 { self.supply_ops.read_link(page) }
    fn write_link(&mut self, page: u64, next: u64) { self.supply_ops.write_link(page, next); }
    fn acquire(&mut self, page: u64) { self.supply_ops.acquire(page); }
    fn release_shared(&mut self, page: u64) -> bool { self.supply_ops.release_shared(page) }
}

impl crate::pf_core::LowPfOps64 for LowPfHw64<'_> {
    fn read_entry(&self, idx: usize) -> u64 { self.entries[idx].0 }
    fn write_entry(&mut self, idx: usize, raw: u64) { self.entries[idx] = Entry64(raw); }
    fn replace_mapping(&mut self, idx: usize, raw: u64) { replace_mapping(&mut self.entries[idx], Entry64(raw)); }
    fn get_ref_count(&self, page: u64) -> crate::memory::RefCount {
        unsafe { self.supply_ops.0.references(page) }
    }
    fn copy_phys_page(&mut self, src_page: u64, dst_page: u64) { copy_phys_page(src_page, dst_page); }
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        let saved = temp_swap(old_phys);
        let src = unsafe {
            let tp = &raw mut TEMP_PAGE;
            core::slice::from_raw_parts_mut((*tp).0.as_mut_ptr() as *mut Entry64, 512)
        };
        let mut hw = KernelPagingHw;
        crate::paging_core::share_and_copy_e64(src, &mut self.entries[child_base..child_base + 512], &mut hw);
        let _ = temp_swap(saved);
    }
    fn invlpg(&mut self, page_idx: usize) { crate::x86::invlpg(page_idx * PAGE_SIZE); }
    fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    fn flush_tlb(&mut self) { flush_tlb(); }
}

/// Handle a low (< 3 GiB) user page fault via the verified `arch_abi::pf_core`
/// guarded fault path (calling `take_page_core`/`release_page_core` directly).
pub(crate) fn handle_low_pf(address: usize, error: u64, legacy: bool) -> bool {
    let index = address / PAGE_SIZE;
    let zero_page = physical_page((&raw const crate::ZERO_PAGE) as usize);
    let nx = nx_enabled();
    let pae = cpu_mode() == CpuMode::Pae;
    crate::memory::with_supply_mut(|supply, input, ownership| {
        match entries() {
            Entries::E32(e) => {
                let mut hw = LowPfHw32 { entries: e, supply_ops: crate::memory::MetalSupplyOps(ownership) };
                crate::pf_core::handle_low_pf_e32_guarded(index, error, zero_page, supply, input, &mut hw)
            }
            Entries::E64(e) => {
                let mut hw = LowPfHw64 { entries: e, supply_ops: crate::memory::MetalSupplyOps(ownership) };
                crate::pf_core::handle_low_pf_e64_guarded(index, error, legacy, nx, pae, zero_page, supply, input, &mut hw)
            }
        }
    })
}

#[inline]
fn copy_phys_to_fresh_page(old_phys: u64) -> u64 {
    // Both frames are reached through the resident physical window.
    // A COW operation must never dereference a guest virtual address.
    let scratch = &raw mut crate::SCRATCH;
    let saved = temp_swap(old_phys);
    unsafe { core::ptr::copy_nonoverlapping(
        (&raw const TEMP_PAGE).cast::<u8>(), scratch.cast::<u8>(), PAGE_SIZE); }
    let _ = fresh_temp_page();
    unsafe { core::ptr::copy_nonoverlapping(
        scratch.cast::<u8>(), (&raw mut TEMP_PAGE).cast::<u8>(), PAGE_SIZE); }
    temp_swap(saved)
}

/// Hardware/memory adapter for Legacy 32-bit `paging_core` operations.
struct KernelLowHw32<'a> {
    entries: &'a mut [Entry32],
}

impl crate::paging_core::LowOps32 for KernelLowHw32<'_> {
    #[inline]
    fn read_entry(&self, idx: usize) -> Entry32 { self.entries[idx] }
    #[inline]
    fn write_entry(&mut self, idx: usize, entry: Entry32) {
        let _ = replace_entry(&mut self.entries[idx], entry);
    }
    #[inline]
    fn replace_mapping(&mut self, idx: usize, entry: Entry32) {
        replace_mapping(&mut self.entries[idx], entry);
    }
    #[inline]
    fn get_ref_count(&self, page: u64) -> crate::paging_core::RefCount {
        crate::memory::get_ref_count(page)
    }
    #[inline]
    fn inc_shared_count(&mut self, page: u64) {
        crate::memory::inc_shared_count(page);
    }
    #[inline]
    fn alloc_page(&mut self) -> u64 {
        crate::memory::take_page().expect("COW has no supplied backing page")
    }
    #[inline]
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64 {
        copy_phys_to_fresh_page(old_phys)
    }
    #[inline]
    fn release_page(&mut self, page: u64) {
        crate::memory::release_page(page);
    }
    #[inline]
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        let saved = temp_swap(old_phys);
        let src = unsafe {
            let tp = &raw mut TEMP_PAGE;
            core::slice::from_raw_parts_mut((*tp).0.as_mut_ptr() as *mut Entry32, 1024)
        };
        let mut hw = KernelPagingHw;
        crate::paging_core::share_and_copy_e32(src, &mut self.entries[child_base..child_base + 1024], &mut hw);
        let _ = temp_swap(saved);
    }
    #[inline]
    fn invlpg(&mut self, page_idx: usize) {
        crate::x86::invlpg(page_idx * PAGE_SIZE);
    }
    #[inline]
    fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    #[inline]
    fn flush_tlb(&mut self) { flush_tlb(); }
}

/// Hardware/memory adapter for PAE/Compat 64-bit `paging_core` operations.
struct KernelLowHw64<'a> {
    entries: &'a mut [Entry64],
}

impl crate::paging_core::LowOps64 for KernelLowHw64<'_> {
    #[inline]
    fn read_entry(&self, idx: usize) -> Entry64 { self.entries[idx] }
    #[inline]
    fn write_entry(&mut self, idx: usize, entry: Entry64) {
        let _ = replace_entry(&mut self.entries[idx], entry);
    }
    #[inline]
    fn replace_mapping(&mut self, idx: usize, entry: Entry64) {
        replace_mapping(&mut self.entries[idx], entry);
    }
    #[inline]
    fn get_ref_count(&self, page: u64) -> crate::paging_core::RefCount {
        crate::memory::get_ref_count(page)
    }
    #[inline]
    fn inc_shared_count(&mut self, page: u64) {
        crate::memory::inc_shared_count(page);
    }
    #[inline]
    fn alloc_page(&mut self) -> u64 {
        crate::memory::take_page().expect("COW has no supplied backing page")
    }
    #[inline]
    fn copy_to_fresh_page(&mut self, old_phys: u64) -> u64 {
        copy_phys_to_fresh_page(old_phys)
    }
    #[inline]
    fn release_page(&mut self, page: u64) {
        crate::memory::release_page(page);
    }
    #[inline]
    fn share_and_copy_from_phys(&mut self, old_phys: u64, child_base: usize) {
        let saved = temp_swap(old_phys);
        let src = unsafe {
            let tp = &raw mut TEMP_PAGE;
            core::slice::from_raw_parts_mut((*tp).0.as_mut_ptr() as *mut Entry64, 512)
        };
        let mut hw = KernelPagingHw;
        crate::paging_core::share_and_copy_e64(src, &mut self.entries[child_base..child_base + 512], &mut hw);
        let _ = temp_swap(saved);
    }
    #[inline]
    fn invlpg(&mut self, page_idx: usize) {
        crate::x86::invlpg(page_idx * PAGE_SIZE);
    }
    #[inline]
    fn invalidate_tlb(&mut self) { invalidate_tlb(); }
    #[inline]
    fn flush_tlb(&mut self) { flush_tlb(); }
}

/// COW a single entry (leaf data page or page table).
pub fn cow_entry<E: Entry>(entries: &mut [E], idx: usize) {
    let _paging = PagingGuard::lock();
    debug_assert!(idx < recursive_idx(),
        "cow_entry: idx {} is at or above recursive entry, must be a user entry", idx);
    E::cow_entry_at(entries, idx);
}

// =============================================================================
// Free user pages
// =============================================================================

/// Free all user-space pages and page tables.
pub fn free_user_pages() {
    let _paging = PagingGuard::lock();
    crate::high_paging::clean();
    match entries() {
        Entries::E32(e) => {
            let mut hw = KernelLowHw32 { entries: e };
            crate::paging_core::free_user_e32_core(&mut hw);
        }
        Entries::E64(e) => {
            let mut hw = KernelLowHw64 { entries: e };
            crate::paging_core::free_user_e64_core(&mut hw);
        }
    }
}

// =============================================================================
// Mode switching trampoline support
// =============================================================================

/// Dedicated low identity hierarchy used only while toggling PAE/compat mode.
/// The boot SCRATCH page cannot be reused here: page-zero COW operations use
/// it after startup, and a leaf PTE alone is ineffective once PDPT[0] has been
/// removed by `finish_setup_paging`.
/// Identity-map the page holding `toggle_prot_compat` so the function can run
/// at its physical address while paging is briefly disabled during a mode
/// toggle. The linker places the boot section in the first physical page and
/// asserts the toggle fits there. Compute its page from the symbol as well.
/// Returns the previous PDPT[0] value to pass back to `clear_trampoline()`.
pub fn ensure_trampoline_mapped() -> u64 {
    if let Entries::E64(e) = entries() {
        let root = root_base();
        let saved = e[root].0;
        let table = unsafe { &*KERNEL_PAGES.cast::<PaePages>() };
        let _ = replace_entry(&mut e[root], Entry64::new(boot_phys_page(&table.trampoline_pd.0), true, false));
        // Needed when the target is PAE; harmless when the target is compat.
        sync_hw_pdpt();
        // PAE caches all four PDPTEs on MOV CR3. INVLPG cannot make a newly
        // installed PDPT[0] visible before the trampoline's physical jump.
        crate::x86::flush_tlb();
        saved
    } else {
        0
    }
}

/// Restore PDPT[0] after a mode toggle.
pub fn clear_trampoline(saved: u64) {
    if let Entries::E64(e) = entries() {
        let _ = replace_entry(&mut e[root_base()], Entry64(saved));
    }
    sync_hw_pdpt();
    crate::x86::flush_tlb();
}

/// Map one heap page using only caller-supplied data and table storage.
pub(crate) fn map_heap_page(address: usize, frame: u64, table: u64) -> bool {
    assert!(address.is_multiple_of(PAGE_SIZE) && (heap_base()..heap_end()).contains(&address));
    let _guard = PagingGuard::lock();
    refresh_kernel_mappings();
    fn install<E: Entry>(e: &mut [E], address: usize, frame: u64, table: u64) -> bool {
        let index = page_idx(address);
        let parent = parent_index::<E>(index);
        let consumed = !e[parent].present();
        if consumed {
            let saved = temp_swap(table);
            unsafe { core::ptr::write_bytes((&raw mut TEMP_PAGE).cast::<u8>(), 0, PAGE_SIZE); }
            let _ = temp_swap(saved);
            let _ = write_kernel(e, kernel_table::<E>(index, table));
            flush_tlb();
        }
        assert!(!e[index].present(), "heap page already mapped");
        let saved = temp_swap(frame);
        unsafe { core::ptr::write_bytes((&raw mut TEMP_PAGE).cast::<u8>(), 0, PAGE_SIZE); }
        let _ = temp_swap(saved);
        let mut entry = E::new(frame, true, false);
        entry.set_no_execute(true);
        entry.set_raw(entry.raw() | flags::FOREIGN);
        let _ = write_kernel(e, kernel_leaf::<E>(index, entry.raw()));
        crate::x86::invlpg(address);
        consumed
    }
    match entries() {
        Entries::E32(e) => install(e, address, frame, table),
        Entries::E64(e) => install(e, address, frame, table),
    }
}

/// Install borrowed physical storage in the privileged window.
/// Install one page of a privileged physical window.
pub fn map_kernel_page(vpage: usize, ppage: u64, flags: u64) { map_kernel_physical(vpage, 1, ppage, flags); }

pub fn map_kernel_physical(vpage: usize, count: usize, ppage: u64, extra_flags: u64) {
    let _paging = PagingGuard::lock();
    assert!(vpage >= 0xc0000000 / PAGE_SIZE);
    let extra_flags = (extra_flags | flags::FOREIGN) & !flags::USER;
    let mmio = extra_flags & arch_abi::MAP_MMIO != 0;
    match entries() {
        Entries::E32(e) => {
            for i in 0..count {
                let incoming = crate::paging_core::build_kernel_entry_e32(ppage + i as u64, extra_flags, mmio);
                replace_kernel_mapping(e, kernel_leaf::<Entry32>(vpage + i, incoming.raw()));
            }
        }
        Entries::E64(e) => {
            for i in 0..count {
                let incoming = crate::paging_core::build_kernel_entry_e64(ppage + i as u64, extra_flags, mmio);
                replace_kernel_mapping(e, kernel_leaf::<Entry64>(vpage + i, incoming.raw()));
            }
        }
    }
    if count != 0 { flush_tlb(); }
}

/// Harden kernel memory permissions
/// - .text: read-only, executable
/// - .rodata: read-only, non-executable (if NX available)
/// - .data/.bss: read-write, non-executable (if NX available)
fn harden_kernel<E: Entry>(entries: &mut [E]) {
    // Get linker symbols
    unsafe extern "C" {
        static _kernel_start: u8;
        static _etext: u8;
        static _erodata: u8;
        static _data: u8;
    }

    let text_start = (&raw const _kernel_start) as usize;
    let text_end = (&raw const _etext) as usize;
    let rodata_end = (&raw const _erodata) as usize;
    let data_start = (&raw const _data) as usize;
    let data_end = crate::boot_mem::end();

    let text_start_page = page_idx(text_start);
    let text_end_page = page_idx(text_end + PAGE_SIZE - 1);
    let rodata_end_page = page_idx(rodata_end + PAGE_SIZE - 1);
    let data_start_page = page_idx(data_start);
    let data_end_page = page_idx(data_end + PAGE_SIZE - 1);

    lib::compact_println!("Hardening kernel:");
    lib::compact_println!("  .text:   {:#x}-{:#x} (pages {}-{}): R-X",
        text_start, text_end, text_start_page, text_end_page);
    lib::compact_println!("  .rodata: {:#x}-{:#x} (pages {}-{}): R-- NX",
        text_end, rodata_end, text_end_page, rodata_end_page);
    lib::compact_println!("  .data:   {:#x}-{:#x} (pages {}-{}): RW- NX",
        data_start, data_end, data_start_page, data_end_page);

    E::harden_kernel_slice(
        entries,
        text_start_page,
        text_end_page,
        rodata_end_page,
        data_start_page,
        data_end_page,
    );
    lib::compact_println!("Kernel hardening complete");
}
