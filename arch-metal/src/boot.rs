//! Unified Ring-0 bare-metal boot flow:
//! `entry.asm -> arch_metal::boot::run (Ring 0, alloc-free) -> enter_ring1() -> kernel (Ring 1)`.
//!
//! Owns every one-shot privileged bring-up step (Multiboot1/2 capture, BSP/AP
//! core setup, boot frame carving, resident kernel page tables, FrameOwnership
//! backing, AP startup with guarded stacks, ACPI HPET discovery, PIC/PIT/HPET/
//! TSC/LAPIC calibration, stack guard unmapping, and `enter_ring1()`).
//!
//! Neither the BSP nor any AP enters `kernel` until it is already in Ring 1.

use crate::x86::X86 as _;
use arch_ring0::PageBootstrap;
use arch_abi::page_supply::{FAULT_PAGES, FrameLayout, FrameOwnership, MemoryRegion};
use core::mem::MaybeUninit;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::boot_irq::WorkerTimer;
use crate::paging::{KERNEL_BASE, LOW_MEM_BASE, PAGE_SIZE};
use crate::KERNEL_PHYS;
use crate::{acpi, boot_irq, boot_mem, descriptors, irq, memory, paging, smp, x86};

/// Multiboot memory map entry (from the bootloader's info block).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct MultibootMmapEntry {
    pub size: u32,
    pub base: u64,
    pub length: u64,
    pub typ: u32,
}

/// Multiboot info structure (from GRUB or our bootloader).
///
/// `repr(C)` reproduces the spec offsets exactly: the u16 run keeps
/// `framebuffer_addr` at offset 88, which is 8-aligned, so no padding is
/// inserted anywhere. Fields past `mmap_addr` are only valid under their
/// `flags` bit; our legacy bootloader zero-fills them (bit 12 clear), GRUB
/// fills the framebuffer block when the header requests video.
#[repr(C)]
pub struct MultibootInfo {
    pub flags: u32,
    pub mem_lower: u32,
    pub mem_upper: u32,
    pub boot_device: u32,
    pub cmdline: u32,
    pub mods_count: u32,
    pub mods_addr: u32,
    pub syms: [u32; 4],
    pub mmap_length: u32,
    pub mmap_addr: u32,
    pub drives_length: u32,
    pub drives_addr: u32,
    pub config_table: u32,
    pub boot_loader_name: u32,
    pub apm_table: u32,
    pub vbe_control_info: u32,
    pub vbe_mode_info: u32,
    pub vbe_mode: u16,
    pub vbe_interface_seg: u16,
    pub vbe_interface_off: u16,
    pub vbe_interface_len: u16,
    pub framebuffer_addr: u64,
    pub framebuffer_pitch: u32,
    pub framebuffer_width: u32,
    pub framebuffer_height: u32,
    pub framebuffer_bpp: u8,
    /// 0 = indexed, 1 = direct RGB, 2 = EGA text (B8000-style cells).
    pub framebuffer_type: u8,
    /// The spec text puts color_info at offset 110, but GRUB fills the block
    /// through multiboot.h's struct, where color_info is a *union containing a
    /// u32* — 4-aligned, so it really lands at 112. Observed on GRUB 2.12/OVMF:
    /// reading at 110 yields (0,0,16,8,…). Match GRUB, the only multiboot
    /// loader we use (our own bootloader zero-fills all of this).
    pub color_pad: [u8; 2],
    /// For type 1: (red_pos, red_size, green_pos, green_size, blue_pos, blue_size).
    pub color_info: [u8; 6],
}

/// `flags` bit: the framebuffer fields above are valid.
pub const MULTIBOOT_INFO_FRAMEBUFFER: u32 = 1 << 12;

const MULTIBOOT_BOOTLOADER_MAGIC: u32 = 0x2BAD_B002;
const MULTIBOOT2_BOOTLOADER_MAGIC: u32 = 0x36D7_6289;
const PHYS_TO_SEG: usize = KERNEL_BASE - KERNEL_PHYS;

unsafe extern "C" {
    static _kernel_start: u8;
    static ARCH_STACK_GUARD: u8;
}

/// Raw Multiboot module captured pre-paging (policy stays in `kernel`).
#[derive(Clone, Copy)]
pub struct RawBootModule {
    pub start: u32,
    pub end: u32,
    pub cmdline: [u8; 256],
    pub cmdline_len: usize,
}

/// Immutable Ring-0 → Ring-1 boot handoff passed to the kernel's Ring-1 entry.
pub struct BootHandoff {
    pub info: MultibootInfo,
    pub mmap: [MultibootMmapEntry; 128],
    pub mmap_count: usize,
    pub cmdline: [u8; 512],
    pub cmdline_len: usize,
    pub modules: [Option<RawBootModule>; arch_abi::MAX_BOOT_MODULES],
    pub layout: &'static FrameLayout,
    pub ownership: FrameOwnership,
    pub occupied: [Range<u64>; 32],
    pub occupied_len: usize,
    pub heap_base: usize,
    pub heap_end: usize,
    pub conventional_pages: usize,
    pub user_tsc_clock: Option<(u64, u64)>,
    pub online_cpus: usize,
    pub apic_ids: [u32; smp::MAX_CORES],
    pub has_media_core: bool,
    pub has_worker_timer: bool,
}

impl BootHandoff {
    pub fn mmap_entries(&self) -> &[MultibootMmapEntry] {
        &self.mmap[..self.mmap_count]
    }
    pub fn cmdline_bytes(&self) -> &[u8] {
        &self.cmdline[..self.cmdline_len]
    }
    pub fn occupied_ranges(&self) -> &[Range<u64>] {
        &self.occupied[..self.occupied_len]
    }
    pub fn early_log_bytes(&self) -> &[u8] {
        let len = EARLY_LOG_LEN.load(core::sync::atomic::Ordering::Acquire).min(EARLY_LOG_CAP);
        unsafe { core::slice::from_raw_parts((&raw const EARLY_LOG_BUF).cast::<u8>(), len) }
    }
}

static HANDOFF: core::cell::SyncUnsafeCell<MaybeUninit<BootHandoff>> =
    core::cell::SyncUnsafeCell::new(MaybeUninit::uninit());

// AP bring-up synchronization (single-use during boot).
static READY: [AtomicU32; smp::MAX_CORES] = [const { AtomicU32::new(0) }; smp::MAX_CORES];
static TICKS_PER_US: AtomicU32 = AtomicU32::new(0);
static AP_RELEASE: AtomicBool = AtomicBool::new(false);
static WORKER_TIMER: core::cell::SyncUnsafeCell<Option<WorkerTimer>> =
    core::cell::SyncUnsafeCell::new(None);
static AP_RING1_ENTRY: core::cell::SyncUnsafeCell<Option<fn(u32) -> !>> =
    core::cell::SyncUnsafeCell::new(None);

/// Alloc-free physical frame carver over `FrameLayout` for one-shot Ring-0
/// boot allocations (resident kernel page tables, aperture, `FrameOwnership`,
/// guarded AP stacks, and AP fault reserves).
struct BootFrameCarver {
    layout: &'static FrameLayout,
    reserved: [Range<u64>; 32],
    reserved_len: usize,
    /// Ranges to report as occupied to `kernel::phys_mm` (excludes temporary
    /// boot frames like the AP trampoline that are freed before handoff).
    occupied: [Range<u64>; 32],
    occupied_len: usize,
}

impl BootFrameCarver {
    fn new(layout: &'static FrameLayout, kernel_range: Range<u64>, trampoline: Option<u64>) -> Self {
        let mut this = Self {
            layout,
            reserved: [const { 0..0 }; 32],
            reserved_len: 0,
            occupied: [const { 0..0 }; 32],
            occupied_len: 0,
        };
        this.add_range_to_reserved(kernel_range.clone());
        this.add_range_to_occupied(kernel_range);
        if let Some(page) = trampoline {
            this.add_range_to_reserved(page..page + 1);
        }
        this
    }

    fn push_merged(list: &mut [Range<u64>; 32], len: &mut usize, range: Range<u64>) {
        if range.is_empty() { return; }
        for slot in &mut list[..*len] {
            if slot.end == range.start {
                slot.end = range.end;
                return;
            }
            if range.end == slot.start {
                slot.start = range.start;
                return;
            }
        }
        assert!(*len < list.len(), "too many boot frame ranges");
        list[*len] = range;
        *len += 1;
    }

    fn add_range_to_reserved(&mut self, range: Range<u64>) {
        Self::push_merged(&mut self.reserved, &mut self.reserved_len, range);
    }

    fn add_range_to_occupied(&mut self, range: Range<u64>) {
        Self::push_merged(&mut self.occupied, &mut self.occupied_len, range);
    }

    /// Carve one usable frame `>= 1 MiB` and `< max_frame`.
    fn alloc_below(&mut self, max_frame: u64) -> Option<u64> {
        const MIN_FRAME: u64 = 0x10_0000 / PAGE_SIZE as u64; // leave < 1 MiB for ISA/legacy
        for region in self.layout.regions() {
            let mut f = region.first.max(MIN_FRAME);
            let end = region.end.min(max_frame);
            while f < end {
                if let Some(r) = self.reserved[..self.reserved_len].iter().find(|r| r.contains(&f)) {
                    f = r.end;
                    continue;
                }
                self.add_range_to_reserved(f..f + 1);
                self.add_range_to_occupied(f..f + 1);
                return Some(f);
            }
        }
        None
    }

    fn alloc_resident(&mut self) -> Option<u64> {
        self.alloc_below(1u64 << 20) // < 4 GiB
    }

    fn alloc_any(&mut self) -> Option<u64> {
        self.alloc_below(u64::MAX)
    }
}

const EARLY_LOG_CAP: usize = 8192;
static EARLY_LOG_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static mut EARLY_LOG_BUF: [u8; EARLY_LOG_CAP] = [0; EARLY_LOG_CAP];

fn early_debug_byte(b: u8) {
    let idx = EARLY_LOG_LEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if idx < EARLY_LOG_CAP {
        unsafe { (&raw mut EARLY_LOG_BUF).cast::<u8>().add(idx).write(b); }
    }
    x86::cpu().outb(0xE9, b);
}

unsafe fn capture_boot_info(
    magic: u32,
    info: *const u8,
    mmap_out: &mut [MultibootMmapEntry; 128],
    cmdline_out: &mut [u8],
) -> (MultibootInfo, usize, usize, [Option<RawBootModule>; arch_abi::MAX_BOOT_MODULES], [u8; 4096], usize) {
    assert!(
        magic == MULTIBOOT_BOOTLOADER_MAGIC || magic == MULTIBOOT2_BOOTLOADER_MAGIC,
        "Bad Multiboot magic: {:#x}",
        magic,
    );
    if magic == MULTIBOOT2_BOOTLOADER_MAGIC {
        return unsafe { capture_boot_info_v2(info, mmap_out, cmdline_out) };
    }
    let src = (info as usize).wrapping_add(PHYS_TO_SEG) as *const MultibootInfo;
    let inf = unsafe { core::ptr::read_unaligned(src) };
    let mut count = 0;
    if inf.flags & (1 << 6) != 0 {
        count = (inf.mmap_length as usize / core::mem::size_of::<MultibootMmapEntry>()).min(128);
        let m = (inf.mmap_addr as usize).wrapping_add(PHYS_TO_SEG) as *const MultibootMmapEntry;
        for (i, slot) in mmap_out.iter_mut().enumerate().take(count) {
            *slot = unsafe { core::ptr::read_unaligned(m.add(i)) };
        }
    }
    let mut cmdline_len = 0;
    if inf.flags & (1 << 2) != 0 && inf.cmdline != 0 {
        let command = (inf.cmdline as usize).wrapping_add(PHYS_TO_SEG) as *const u8;
        while cmdline_len < cmdline_out.len() {
            let b = unsafe { core::ptr::read_volatile(command.add(cmdline_len)) };
            if b == 0 { break; }
            cmdline_out[cmdline_len] = b;
            cmdline_len += 1;
        }
    }
    let mut modules = [None; arch_abi::MAX_BOOT_MODULES];
    if inf.flags & (1 << 3) != 0 && inf.mods_addr != 0 {
        let mods = (inf.mods_addr as usize).wrapping_add(PHYS_TO_SEG) as *const [u32; 4];
        let mut out_idx = 0usize;
        for i in 0..(inf.mods_count as usize) {
            if out_idx >= modules.len() { break; }
            let [start, end, string, _] = unsafe { core::ptr::read_unaligned(mods.add(i)) };
            let mut cmdline = [0u8; 256];
            let mut len = 0usize;
            if string != 0 {
                let s = (string as usize).wrapping_add(PHYS_TO_SEG) as *const u8;
                while len < cmdline.len() {
                    let b = unsafe { core::ptr::read_volatile(s.add(len)) };
                    if b == 0 { break; }
                    cmdline[len] = b;
                    len += 1;
                }
            }
            modules[out_idx] = Some(RawBootModule { start, end, cmdline, cmdline_len: len });
            out_idx += 1;
        }
    }
    (inf, count, cmdline_len, modules, [0; 4096], 0)
}

unsafe fn capture_boot_info_v2(
    info: *const u8,
    mmap_out: &mut [MultibootMmapEntry; 128],
    cmdline_out: &mut [u8],
) -> (MultibootInfo, usize, usize, [Option<RawBootModule>; arch_abi::MAX_BOOT_MODULES], [u8; 4096], usize) {
    let src = (info as usize).wrapping_add(PHYS_TO_SEG) as *const u8;
    let total_size = unsafe { core::ptr::read_unaligned(src.cast::<u32>()) as usize };
    assert!((16..=16 * 1024 * 1024).contains(&total_size), "invalid Multiboot2 info size");
    let mut normalized = MultibootInfo {
        flags: 0, mem_lower: 0, mem_upper: 0, boot_device: 0, cmdline: 0,
        mods_count: 0, mods_addr: 0, syms: [0; 4], mmap_length: 0, mmap_addr: 0,
        drives_length: 0, drives_addr: 0, config_table: 0, boot_loader_name: 0,
        apm_table: 0, vbe_control_info: 0, vbe_mode_info: 0, vbe_mode: 0,
        vbe_interface_seg: 0, vbe_interface_off: 0, vbe_interface_len: 0,
        framebuffer_addr: 0, framebuffer_pitch: 0, framebuffer_width: 0,
        framebuffer_height: 0, framebuffer_bpp: 0, framebuffer_type: 0,
        color_pad: [0; 2], color_info: [0; 6],
    };
    let mut mmap_count = 0usize;
    let mut cmdline_len = 0usize;
    let mut modules = [None; arch_abi::MAX_BOOT_MODULES];
    let mut mod_idx = 0usize;
    let mut acpi_rsdp = [0u8; 4096];
    let mut acpi_rsdp_len = 0usize;
    let mut offset = 8usize;

    while offset.checked_add(8).is_some_and(|end| end <= total_size) {
        let tag = unsafe { src.add(offset) };
        let tag_type = unsafe { core::ptr::read_unaligned(tag.cast::<u32>()) };
        let tag_size = unsafe { core::ptr::read_unaligned(tag.add(4).cast::<u32>()) as usize };
        assert!(tag_size >= 8 && offset + tag_size <= total_size, "invalid Multiboot2 tag");
        if tag_type == 0 { break; }
        match tag_type {
            1 => {
                let bytes = (tag_size - 8).min(cmdline_out.len());
                for i in 0..bytes {
                    let byte = unsafe { core::ptr::read_volatile(tag.add(8 + i)) };
                    if byte == 0 { break; }
                    cmdline_out[cmdline_len] = byte;
                    cmdline_len += 1;
                }
                normalized.flags |= 1 << 2;
            }
            3 if tag_size >= 17 => {
                if mod_idx < modules.len() {
                    let start = unsafe { core::ptr::read_unaligned(tag.add(8).cast::<u32>()) };
                    let end = unsafe { core::ptr::read_unaligned(tag.add(12).cast::<u32>()) };
                    let command_bytes = tag_size - 16;
                    let mut cmdline = [0u8; 256];
                    let mut len = 0usize;
                    while len < cmdline.len() && len < command_bytes {
                        let byte = unsafe { core::ptr::read_volatile(tag.add(16 + len)) };
                        if byte == 0 { break; }
                        cmdline[len] = byte;
                        len += 1;
                    }
                    modules[mod_idx] = Some(RawBootModule { start, end, cmdline, cmdline_len: len });
                    mod_idx += 1;
                }
            }
            6 if tag_size >= 16 => {
                let entry_size = unsafe { core::ptr::read_unaligned(tag.add(8).cast::<u32>()) as usize };
                assert!(entry_size >= 24, "invalid Multiboot2 memory map entry size");
                let mut entry_offset = 16usize;
                while entry_offset + entry_size <= tag_size && mmap_count < mmap_out.len() {
                    let entry = unsafe { tag.add(entry_offset) };
                    mmap_out[mmap_count] = MultibootMmapEntry {
                        size: 20,
                        base: unsafe { core::ptr::read_unaligned(entry.cast::<u64>()) },
                        length: unsafe { core::ptr::read_unaligned(entry.add(8).cast::<u64>()) },
                        typ: unsafe { core::ptr::read_unaligned(entry.add(16).cast::<u32>()) },
                    };
                    mmap_count += 1;
                    entry_offset += entry_size;
                }
                normalized.flags |= 1 << 6;
                normalized.mmap_length = (mmap_count * core::mem::size_of::<MultibootMmapEntry>()) as u32;
            }
            8 if tag_size >= 32 => {
                normalized.framebuffer_addr = unsafe { core::ptr::read_unaligned(tag.add(8).cast::<u64>()) };
                normalized.framebuffer_pitch = unsafe { core::ptr::read_unaligned(tag.add(16).cast::<u32>()) };
                normalized.framebuffer_width = unsafe { core::ptr::read_unaligned(tag.add(20).cast::<u32>()) };
                normalized.framebuffer_height = unsafe { core::ptr::read_unaligned(tag.add(24).cast::<u32>()) };
                normalized.framebuffer_bpp = unsafe { core::ptr::read_unaligned(tag.add(28)) };
                normalized.framebuffer_type = unsafe { core::ptr::read_unaligned(tag.add(29)) };
                if normalized.framebuffer_type == 1 && tag_size >= 38 {
                    for (i, value) in normalized.color_info.iter_mut().enumerate() {
                        *value = unsafe { core::ptr::read_unaligned(tag.add(32 + i)) };
                    }
                }
                normalized.flags |= crate::MULTIBOOT_INFO_FRAMEBUFFER;
            }
            14 | 15 if tag_size > 8 => {
                let bytes = (tag_size - 8).min(acpi_rsdp.len());
                if tag_type == 15 || acpi_rsdp_len == 0 {
                    for (i, value) in acpi_rsdp.iter_mut().enumerate().take(bytes) {
                        *value = unsafe { core::ptr::read_volatile(tag.add(8 + i)) };
                    }
                    acpi_rsdp_len = bytes;
                }
            }
            _ => {}
        }
        offset = (offset + tag_size + 7) & !7;
    }
    assert!(normalized.flags & (1 << 6) != 0, "Multiboot2 memory map missing");
    (normalized, mmap_count, cmdline_len, modules, acpi_rsdp, acpi_rsdp_len)
}

// ============================================================================
// AP Ring-0 bring-up
// ============================================================================

fn calibrate_ap_delay() -> bool {
    let cpu = x86::cpu_capabilities();
    if !cpu.tsc() { return false; }
    let mut hz = 0u64;
    if let Some(ratio) = cpu.tsc_ratio {
        let (den, num, crystal) = (ratio.denominator, ratio.numerator, ratio.crystal_hz);
        if den != 0 && num != 0 {
            hz = u64::from(crystal) * u64::from(num) / u64::from(den);
        }
    }
    if hz == 0 {
        let gate = x86::cpu().inb(0x61);
        x86::cpu().outb(0x61, gate & !3);
        x86::cpu().outb(0x43, 0xb0);
        x86::cpu().outb(0x42, 11932u16 as u8);
        x86::cpu().outb(0x42, (11932u16 >> 8) as u8);
        let low = x86::cpu().inb(0x61) & 0x20 == 0;
        let begin = x86::cpu().rdtsc();
        x86::cpu().outb(0x61, (gate & !2) | 1);
        let mut elapsed = None;
        if low {
            for _ in 0..1_000_000 {
                if x86::cpu().inb(0x61) & 0x20 != 0 {
                    elapsed = Some(x86::cpu().rdtsc().wrapping_sub(begin));
                    break;
                }
                core::hint::spin_loop();
            }
        }
        x86::cpu().outb(0x61, gate);
        let Some(ticks) = elapsed else { return false; };
        hz = ticks.saturating_mul(100);
    }
    let ticks = hz.div_ceil(1_000_000);
    if ticks == 0 || ticks > u32::MAX as u64 { return false; }
    TICKS_PER_US.store(ticks as u32, Ordering::Relaxed);
    true
}

fn ap_delay(us: u32) {
    let begin = x86::cpu().rdtsc();
    let ticks = u64::from(TICKS_PER_US.load(Ordering::Relaxed)) * u64::from(us);
    while x86::cpu().rdtsc().wrapping_sub(begin) < ticks {
        core::hint::spin_loop();
    }
}

fn trampoline_page(layout: &FrameLayout) -> Option<u32> {
    (2..0x80000 / PAGE_SIZE as u64)
        .find(|&page| layout.index(page).is_some())
        .map(|page| (page * PAGE_SIZE as u64) as u32)
}

extern "C" fn ap_ring0_park(id: u32, _argument: usize) -> ! {
    while !AP_RELEASE.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    paging::refresh_kernel_mappings();
    if id != 1 {
        if let Some(timer) = unsafe { *WORKER_TIMER.get() } {
            boot_irq::init_worker_timer(timer);
        }
        if paging::cpu().is_pae() {
            paging::setup_long_mode_tables();
            paging::flush_tlb();
        }
    }
    x86::flush_tlb();
    descriptors::enter_ring1();
    let entry = unsafe { (*AP_RING1_ENTRY.get()).expect("AP ring-1 entry not installed") };
    entry(id)
}

unsafe fn start_aps(
    rsdp: &[u8],
    trampoline: Option<u32>,
    ownership: FrameOwnership,
    carver: &mut BootFrameCarver,
) -> (usize, [u32; smp::MAX_CORES], bool) {
    let mut ids = [0u32; smp::MAX_CORES];
    let own = x86::current_apic_id();
    let count = acpi::processor_ids(rsdp, &mut ids)
        .filter(|&n| own.is_some_and(|id| ids[..n].contains(&id)));
    let mut starts = [const { None }; smp::MAX_CORES];
    let mut apic_ids = [0u32; smp::MAX_CORES];
    let mut selected = 0usize;

    let can_start = count.is_some()
        && count != Some(1)
        && trampoline.is_some()
        && calibrate_ap_delay();

    if can_start {
        let x2 = x86::cpu().rdmsr(0x1b) & (1 << 10) != 0;
        let tls_layout = smp::tls_layout();
        for &id in &ids[..count.unwrap()] {
            if Some(id) == own || (!x2 && id >= 255) {
                continue;
            }
            let tls = match boot_mem::allocate_permanent(tls_layout) {
                Ok(storage) => storage,
                Err(_) => break,
            };
            let trap = paging::reserve_boot_pages(4, true, || carver.alloc_any())
                .expect("cannot reserve AP trap stack");
            let stack = paging::reserve_boot_pages(16, true, || carver.alloc_any())
                .expect("cannot reserve AP kernel stack");
            let fault_pages = core::array::from_fn::<_, FAULT_PAGES, _>(|_| {
                let f = carver.alloc_any().expect("out of AP fault reserve pages");
                arch_ring0::owned_page(f)
            });
            let logical = selected + 1;
            apic_ids[logical] = id;
            starts[selected] = Some((
                id,
                smp::CoreStart {
                    core_id: logical as u32,
                    stack_top: stack as u32 + 65536,
                    trap_stack_top: trap as u32 + 16384 - 16,
                    tls,
                    entry: ap_ring0_park,
                    argument: 0,
                    memory: PageBootstrap::new(ownership, fault_pages),
                    ready: &READY[logical],
                },
            ));
            selected += 1;
        }
    }

    let mut online = 1usize;
    let mut has_media = false;
    for (id, start) in starts.iter_mut().flatten() {
        let id = *id;
        match unsafe { smp::start_core(id, trampoline.unwrap(), start, ap_delay) } {
            Ok(()) => {
                online += 1;
                if start.core_id == 1 { has_media = true; }
                lib::compact_println!("SMP: core {} APIC {} initialized, parking", start.core_id, id);
            }
            Err(_) => {
                lib::compact_panic!("AP startup unacknowledged; retaining bootstrap state");
            }
        }
    }
    lib::compact_println!(
        "SMP: {} CPUs initialized, {} firmware CPUs, {} APs selected",
        online,
        count.unwrap_or(1),
        selected,
    );
    (online, apic_ids, has_media)
}

unsafe extern "Rust" {
    fn retroos_ring1_main(handoff: &'static BootHandoff) -> !;
    fn retroos_ring1_ap_entry(core_id: u32) -> !;
}

/// Assembly entry point called directly by `arch-x86/src/glue/entry.asm`.
/// Performs all Ring-0 hardware bring-up and drops BSP + APs to Ring 1
/// before entering the kernel's Ring-1 entry points (`retroos_ring1_main` /
/// `retroos_ring1_ap_entry`). The kernel never executes in Ring 0.
#[unsafe(no_mangle)]
#[linkage = "weak"]
unsafe extern "C" fn boot_kernel(core_id: u32, magic: u32, info: *const u8) -> ! {
    fn bsp(handoff: &'static BootHandoff) -> ! {
        unsafe { retroos_ring1_main(handoff) }
    }
    fn ap(core_id: u32) -> ! {
        unsafe { retroos_ring1_ap_entry(core_id) }
    }
    unsafe { run(core_id, magic, info, bsp, ap) }
}

/// Complete Ring-0 bare-metal boot sequence, then drop to Ring 1 on BSP and all
/// APs before invoking `bsp_entry(&BootHandoff)` or `ap_entry(core_id)`.
///
/// # Safety
/// Called directly from `entry.asm`'s `boot_kernel(core_id, magic, info)`.
unsafe fn run(
    core_id: u32,
    magic: u32,
    info: *const u8,
    bsp_entry: fn(&'static BootHandoff) -> !,
    ap_entry: fn(u32) -> !,
) -> ! {
    if core_id != 0 {
        unsafe {
            smp::init_core(core_id);
            smp::run_secondary();
        }
    }
    let handoff = unsafe { prepare_ring0(magic, info, ap_entry) };
    descriptors::enter_ring1();
    bsp_entry(handoff)
}

#[inline(never)]
unsafe fn prepare_ring0(
    magic: u32,
    info: *const u8,
    ap_entry: fn(u32) -> !,
) -> &'static BootHandoff {
    let mut mmap_buf = [MultibootMmapEntry { size: 0, base: 0, length: 0, typ: 0 }; 128];
    let mut boot_cmdline = [0u8; 512];
    let (boot_info, mmap_count, boot_cmdline_len, modules, acpi_rsdp, acpi_rsdp_len) =
        unsafe { capture_boot_info(magic, info, &mut mmap_buf, &mut boot_cmdline) };

    unsafe { smp::init_core(0); }
    assert!(boot_info.flags & (1 << 6) != 0, "No Multiboot memory map");

    lib::term::term().set_aperture(Some(LOW_MEM_BASE + 0xB8000));
    lib::log::set_core_id_source(smp::current_core_id);
    lib::log::set_debug_sink(early_debug_byte);

    let conventional_end = unsafe { ((LOW_MEM_BASE + 0x413) as *const u16).read_unaligned() } as usize * 1024;
    let ebda = unsafe { ((LOW_MEM_BASE + 0x40e) as *const u16).read_unaligned() } as usize * 16;
    let conventional_pages = boot_mem::conventional_pages(conventional_end, ebda);

    let mut boot_memory = unsafe { boot_mem::BootMemory::new() };
    let module_ranges = modules.iter().flatten().filter_map(|m| {
        (m.end > m.start).then_some((
            u64::from(m.start) / PAGE_SIZE as u64,
            u64::from(m.end).div_ceil(PAGE_SIZE as u64),
        ))
    });
    let layout = boot_memory.frame_layout(
        mmap_buf[..mmap_count].iter().map(|entry| MemoryRegion {
            base: entry.base, length: entry.length, usable: entry.typ == 1,
        }),
        memory::physical_page_limit(),
        boot_mem::legacy_low_reservations(conventional_pages).into_iter().chain(module_ranges),
    ).expect("cannot reserve boot RAM layout");
    boot_memory.finish();

    let kernel_size = boot_mem::end() - (&raw const _kernel_start) as usize;
    let kernel_low_page = (KERNEL_PHYS / PAGE_SIZE) as u64;
    let kernel_high_page = (KERNEL_PHYS + kernel_size).div_ceil(PAGE_SIZE) as u64;

    let trampoline = trampoline_page(layout);
    let trampoline_frame = trampoline.map(|addr| u64::from(addr) / PAGE_SIZE as u64);
    let mut carver = BootFrameCarver::new(layout, kernel_low_page..kernel_high_page, trampoline_frame);

    // Pre-populate shared resident kernel page-table parents before AP startup.
    let mut pt = carver.alloc_resident().expect("kernel page table");
    for page in (LOW_MEM_BASE / PAGE_SIZE..1 << 20).step_by(512) {
        if paging::map_supervisor(page, 0, 0, arch_abi::KernelMapMode::Unmap, false, Some(pt)) {
            pt = carver.alloc_resident().expect("kernel page table");
        }
    }

    // Permanent FrameOwnership table carved downward from heap_end().
    let zero_page = paging::physical_page(&crate::ZERO_PAGE as *const _ as usize);
    let ownership_pages = FrameOwnership::storage_layout(layout.frame_count())
        .size()
        .div_ceil(PAGE_SIZE)
        .max(1);
    let ownership_storage = paging::reserve_boot_pages(
        ownership_pages,
        false,
        || carver.alloc_any(),
    ).expect("cannot reserve frame ownership table");
    // The carved storage is zeroed, resident and exclusively the table's from here on.
    let counts = unsafe {
        core::slice::from_raw_parts(ownership_storage.cast::<arch_ring0::AtomicRefCount>(), layout.frame_count())
    };
    let ownership = FrameOwnership::from_slices(layout.regions(), counts, zero_page);
    memory::configure(ownership);

    // Start APs (trampoline + guarded AP stacks carved from heap_end()).
    unsafe { *AP_RING1_ENTRY.get() = Some(ap_entry); }
    let (online_cpus, apic_ids, has_media_core) =
        unsafe { start_aps(&acpi_rsdp[..acpi_rsdp_len], trampoline, ownership, &mut carver) };

    // Drop boot identity map, enable NX/WC-PAT, harden kernel, freeze heap_end().
    paging::finish_setup_paging();

    // ACPI HPET discovery + PIC/PIT/HPET/TSC/LAPIC calibration + PS/2 probe.
    let tagged_hpet = if acpi_rsdp_len != 0 {
        acpi::hpet_base_from_rsdp(&acpi_rsdp[..acpi_rsdp_len])
    } else {
        None
    };
    let hpet_base = tagged_hpet.or_else(acpi::hpet_base_from_legacy_scan);
    boot_irq::init_interrupts(hpet_base, |_stage| {});

    // Stack guard pages below BSP kernel and arch stacks.
    let kstack_guard = (&raw const crate::KERNEL_STACK_GUARD) as usize;
    let astack_guard = (&raw const ARCH_STACK_GUARD) as usize;
    paging::map_supervisor(kstack_guard / PAGE_SIZE, 1, 0, arch_abi::KernelMapMode::Unmap, false, None);
    paging::map_supervisor(astack_guard / PAGE_SIZE, 1, 0, arch_abi::KernelMapMode::Unmap, false, None);

    // Release APs with the calibrated BSP worker timer so they finish Ring-0
    // setup and enter Ring 1.
    let user_tsc_clock = irq::user_tsc_clock();
    let worker_timer = boot_irq::worker_timer();
    unsafe { *WORKER_TIMER.get() = worker_timer; }
    AP_RELEASE.store(true, Ordering::Release);

    let dst = HANDOFF.get().cast::<BootHandoff>();
    unsafe {
        dst.write(BootHandoff {
            info: boot_info,
            mmap: mmap_buf,
            mmap_count,
            cmdline: boot_cmdline,
            cmdline_len: boot_cmdline_len,
            modules,
            layout,
            ownership,
            occupied: carver.occupied,
            occupied_len: carver.occupied_len,
            heap_base: paging::heap_base(),
            heap_end: paging::heap_end(),
            conventional_pages,
            user_tsc_clock,
            online_cpus,
            apic_ids,
            has_media_core,
            has_worker_timer: worker_timer.is_some(),
        });
        &*dst
    }
}
