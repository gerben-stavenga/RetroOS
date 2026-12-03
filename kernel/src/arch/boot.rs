//! Ring-1 bare-metal kernel entry.
//!
//! Entry flow:
//! 1. `entry.asm` → `boot_kernel` → `arch::boot::run` (Ring 0, alloc-free)
//! 2. `arch::boot::run` drops BSP and all APs to Ring 1 (`enter_ring1()`)
//! 3. `kernel_main` (BSP) and `smp::ap_entry` (APs) run purely in Ring 1.

#[path = "smp.rs"]
mod smp;

use arch::boot::BootHandoff;
use arch::{irq, paging2, x86};
use crate::kernel::phys_mm;
use paging2::PAGE_SIZE;

/// Heap growth belongs to the kernel. Core only installs supplied frames.
struct KernelHeap {
    heap: lib::heap::Heap,
    growing: core::sync::atomic::AtomicBool,
    end: core::sync::atomic::AtomicUsize,
    limit: core::sync::atomic::AtomicUsize,
}
#[global_allocator]
static ALLOCATOR: KernelHeap = KernelHeap {
    heap: lib::heap::Heap::new(),
    growing: core::sync::atomic::AtomicBool::new(false),
    end: core::sync::atomic::AtomicUsize::new(0),
    limit: core::sync::atomic::AtomicUsize::new(0),
};

unsafe impl core::alloc::GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        use core::sync::atomic::Ordering::{Acquire, Release, Relaxed};
        let result = unsafe { self.heap.alloc(layout) };
        if !result.is_null() { return result; }
        while self.growing.compare_exchange(false, true, Acquire, Relaxed).is_err() {
            core::hint::spin_loop();
        }
        // Another CPU may have grown the heap while we waited.
        let mut result = unsafe { self.heap.alloc(layout) };
        if result.is_null() {
            let start = self.end.load(Relaxed);
            let ceiling = self.limit.load(Relaxed);
            let wanted = layout.size().saturating_add(layout.align()).max(16 * 1024);
            let limit = start.saturating_add(wanted).saturating_add(4095) & !4095;
            let limit = limit.min(ceiling);
            let mut end = start;
            let mut table = None;
            while start != 0 && end < limit {
                if table.is_none() { table = phys_mm::alloc_resident_page(); }
                let Some(spare) = table.as_ref() else { break; };
                let Some(frame) = phys_mm::alloc_resident_page() else { break; };
                if arch::map_heap_page(end, frame.into_number(), spare.number()) { table = None; }
                end += 4096;
            }
            if let Some(table) = table { phys_mm::free_phys_page(table); }
            if end != start {
                unsafe { self.heap.add_region(start, end); }
                self.end.store(end, Relaxed);
                result = unsafe { self.heap.alloc(layout) };
            }
        }
        self.growing.store(false, Release);
        result
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: core::alloc::Layout) {
        unsafe { self.heap.dealloc(pointer, layout); }
    }
}

// Boot configuration is immutable after the one-shot handoff and needed for
// the kernel's lifetime.
static mut BOOT_CONFIG: core::mem::MaybeUninit<crate::BootConfig> =
    core::mem::MaybeUninit::uninit();

// Kernel-owned pending line; arch only supplies the CPU-local TLS mechanism.
#[thread_local]
static mut LOG_LINE: lib::log::LineBuffer = lib::log::LineBuffer::new();

fn init_log_context() {
    fn line() -> *mut lib::log::LineBuffer { &raw mut LOG_LINE }
    unsafe { lib::log::set_line_context(line); }
    lib::log::set_core_id_source(arch::smp::current_core_id);
}

/// Mirror a serialized log line to the emulator debug port and optional UART.
fn log_byte(b: u8) {
    x86::outb(0xE9, b);
    crate::kernel::serial_log::write_byte(b);
}

/// Assembly entry point called by `arch-metal/src/entry.asm`.
/// Immediately hands off to `arch::boot::run` (Ring 0), which initializes all
/// privileged hardware and drops BSP + APs to Ring 1 before entering `kernel_main`
/// or `smp::ap_entry`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn boot_kernel(core_id: u32, magic: u32, info: *const u8) -> ! {
    unsafe {
        arch::boot::run(
            core_id,
            magic,
            info,
            kernel_main,
            smp::ap_entry,
            crate::kernel::irq_dispatch::post,
        )
    }
}

/// Ring-1 BSP entry point (called by `arch::boot::run` after `enter_ring1()`).
fn kernel_main(handoff: &'static BootHandoff) -> ! {
    let config = prepare_ring1(handoff);
    let mut machine = unsafe { arch::Metal::bind_current() };
    lib::compact_screenln!(
        &mut *lib::term::term(),
        "Heap: {:#x}..{:#x}",
        handoff.heap_base,
        handoff.heap_end,
    );
    let disks = crate::kernel::block::probe(&mut machine);
    crate::kernel::startup::startup(&mut machine, config, crate::kernel::startup::Storage::Disks(disks));
}

#[inline(never)]
fn prepare_ring1(handoff: &'static BootHandoff) -> &'static crate::BootConfig {
    // Heap bounds come directly from the frozen Ring-0 BootHandoff.
    ALLOCATOR.end.store(handoff.heap_base, core::sync::atomic::Ordering::Relaxed);
    ALLOCATOR.limit.store(handoff.heap_end, core::sync::atomic::Ordering::Relaxed);
    ALLOCATOR.heap.enable_small_cache();

    init_log_context();
    crate::kernel::klog::init_early();
    lib::log::set_debug_sink(log_byte);
    lib::log::set_fatal_handler(fatal_finish);

    if x86::cpu_capabilities().vme() {
        lib::compact_println!("VME enabled");
    } else {
        lib::compact_println!("VME not supported, using software VM86 monitor");
    }

    crate::install_portio(crate::PortIo {
        now_ns: || arch::now(false),
        cycles: || if x86::cpu_capabilities().tsc() { x86::rdtsc() } else { 0 },
        inb: arch::inb, inw: arch::inw, inl: arch::inl, insw: arch::insw,
        outb: arch::outb, outw: arch::outw, outl: arch::outl, outsw: arch::outsw,
    });

    let mut config = read_boot_config(handoff.cmdline_bytes());
    if let Some(port) = config.serial_console_port {
        if crate::kernel::serial_log::init(port) {
            crate::compact_println!("serial: {:?} logging enabled at 115200 8N1", port);
        } else {
            crate::compact_println!("serial: {:?} unavailable", port);
        }
    }

    crate::kernel::display::set_present_hook(crate::fbcon::present);
    crate::set_host_env(crate::HostEnv {
        framebuffer: crate::fbcon::framebuffer,
        debug: crate::DebugSink::Debugcon,
        is_metal: true,
    });

    crate::fbcon::early(&handoff.info);

    let mut screen_guard = lib::term::term();
    let screen = &mut *screen_guard;
    lib::compact_screenln!(screen, "\x1b[96mRetroOS Rust Kernel\x1b[0m");

    crate::kernel::bios_display::set_native_memory(handoff.conventional_pages);
    crate::kernel::platform::init_phys(handoff.layout, handoff.occupied_ranges());
    crate::kernel::platform::install_frame_ownership(handoff.ownership);
    install_isa_dma_memory();
    crate::kernel::platform::allocate_text_frame();
    crate::kernel::klog::init();

    let mut accepted = [None; arch_abi::MAX_BOOT_MODULES];
    for raw in handoff.modules.iter().flatten() {
        crate::multiboot::capture_module(
            raw.start,
            raw.end,
            &raw.cmdline[..raw.cmdline_len],
            &mut accepted,
        );
    }
    let boot_modules = crate::multiboot::handoff_modules(accepted);

    lib::compact_screenln!(screen, "Physical memory: {:#x} pages free", phys_mm::free_page_count());
    lib::compact_screenln!(screen, "Memory regions: {}", handoff.mmap_count);
    for entry in handoff.mmap_entries() {
        if entry.typ == 1 {
            let base = entry.base;
            let length = entry.length;
            lib::compact_screenln!(screen, "  Available: {:#x} - {:#x}", base, base + length);
        }
    }

    lib::compact_screenln!(screen, "Boot: framebuffer init");
    crate::fbcon::init(&handoff.info, screen);
    drop(screen_guard);
    crate::fbcon::panic_present();
    let mut screen_guard = lib::term::term();
    let screen = &mut *screen_guard;
    lib::compact_screenln!(screen, "Boot: framebuffer ready");

    lib::compact_screenln!(screen, "Boot: USB controller initialization");
    use crate::kernel::drivers::xhci;
    xhci::init(xhci::Platform {
        inl: crate::kernel::portio::inl,
        outl: crate::kernel::portio::outl,
        map_uncached: |vpage, page| arch::arch_map_kernel_physical(
            vpage,
            1,
            page,
            paging2::flags::CACHE_DISABLE,
        ),
        allocate_dma: phys_mm::alloc_contig,
        allocate_permanent: |layout| arch::boot_mem::allocate_permanent(layout).map_err(|_| ()),
        now: || irq::now(false),
        push_key: irq::push_key,
        push_mouse: irq::push_mouse,
    });
    crate::kernel::pci::init_msi_targets((0..irq::MSI_SOURCE_COUNT).map(irq::msi_target));

    lib::screenln!(screen);
    lib::compact_screenln!(screen, "\x1b[92mHello from Rust kernel!\x1b[0m");

    config.boot_modules = boot_modules;
    config.user_tsc_clock = handoff.user_tsc_clock;
    if config.boot_modules.iter().any(Option::is_some) {
        config.boot_physical_io = Some(arch_abi::BootPhysicalIo {
            read: arch::aperture::copy_from_physical,
            write: arch::aperture::copy_to_physical,
        });
    }

    irq::timer_delivery_selftest(screen);
    smp::enable_media(handoff.has_media_core);
    smp::enable_parallel(&handoff.apic_ids, handoff.has_worker_timer);

    lib::compact_screenln!(
        screen,
        "Ring1 entered ({} CPUs), paging + interrupts + syscall setup complete",
        handoff.online_cpus,
    );

    let dst = (&raw mut BOOT_CONFIG).cast::<crate::BootConfig>();
    unsafe {
        dst.write(config);
        &*dst
    }
}

/// Read platform boot settings into a `BootConfig`.
fn read_boot_config(multiboot_cmdline: &[u8]) -> crate::BootConfig {
    const SEL: u16 = 0x510;
    const DATA: u16 = 0x511;
    fn select(sel: u16) { x86::outw(SEL, sel); }
    fn read_bytes(buf: &mut [u8]) { for b in buf.iter_mut() { *b = x86::inb(DATA); } }
    fn read_named(name: &[u8], buf: &mut [u8]) -> Option<usize> {
        select(0x0019);
        let mut count_be = [0u8; 4];
        read_bytes(&mut count_be);
        let count = u32::from_be_bytes(count_be);
        for _ in 0..count {
            let mut entry = [0u8; 64];
            read_bytes(&mut entry);
            let size = u32::from_be_bytes(entry[0..4].try_into().unwrap()) as usize;
            let sel = u16::from_be_bytes(entry[4..6].try_into().unwrap());
            let name_end = entry[8..].iter().position(|&c| c == 0).unwrap_or(56);
            if &entry[8..8 + name_end] == name {
                let n = size.min(buf.len());
                select(sel);
                read_bytes(&mut buf[..n]);
                return Some(n);
            }
        }
        None
    }

    let mut cfg = crate::BootConfig::empty();
    cfg.set_serial_services_from_cmdline(multiboot_cmdline);
    cfg.ram_overlay = multiboot_cmdline
        .split(|b| b.is_ascii_whitespace())
        .any(|arg| arg.eq_ignore_ascii_case(b"ram-overlay"));

    cfg.boot_log_only = multiboot_cmdline
        .split(|b| b.is_ascii_whitespace())
        .any(|arg| arg.eq_ignore_ascii_case(b"boot-log-only"));

    cfg.isa_lpc_disappointment = multiboot_cmdline
        .split(|b| b.is_ascii_whitespace())
        .any(|arg| arg.eq_ignore_ascii_case(b"isa-lpc=disappointment"));

    select(0x0000); // FW_CFG_SIGNATURE
    let mut sig = [0u8; 4];
    read_bytes(&mut sig);
    cfg.is_qemu = &sig == b"QEMU";
    if !cfg.is_qemu {
        return cfg;
    }
    let mut buf = [0u8; 4096];
    if let Some(n) = read_named(b"opt/cmdline", &mut buf) { cfg.set_cmdline(&buf[..n]); }
    let mut cwd = [0u8; 256];
    if let Some(n) = read_named(b"opt/cwd", &mut cwd) { cfg.set_cwd(&cwd[..n]); }
    let mut c_root = [0u8; 128];
    if let Some(n) = read_named(b"opt/c_root", &mut c_root) { cfg.set_c_root(&c_root[..n]); }
    let mut dw = [0u8; 64];
    if let Some(n) = read_named(b"opt/debug-watch", &mut dw) {
        cfg.debug_watch = crate::parse_debug_watch(&dw[..n]);
    }
    let mut audio = [0u8; 16];
    if let Some(n) = read_named(b"opt/audio", &mut audio) {
        cfg.audio_mixed = audio[..n].starts_with(b"mixed");
    }
    let mut mcp = [0u8; 16];
    if let Some(n) = read_named(b"opt/mcp", &mut mcp)
        && !cfg.set_mcp_value(&mcp[..n]) {
        crate::compact_println!("serial-control: invalid opt/mcp value");
    }
    cfg
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let Some(mut screen_guard) = lib::term::try_term() else {
        let _ = core::fmt::Write::write_fmt(&mut lib::log::DebugCon, format_args!("KERNEL PANIC: {}\n", info));
        fatal_finish()
    };
    let screen = &mut *screen_guard;
    screen.clear();

    lib::compact_screenln!(screen, "\x1b[91m!!! KERNEL PANIC !!!\x1b[0m");
    lib::compact_screenln!(screen, "{}", crate::build_info::VersionBanner);
    if let Some(location) = info.location() {
        lib::compact_screenln!(screen, "at {}:{}", location.file(), location.line());
    } else {
        lib::compact_screenln!(screen, "at <unknown location>");
    }
    let _ = core::fmt::Write::write_fmt(screen, format_args!("{}\n", info.message()));
    drop(screen_guard);
    fatal_finish()
}

fn fatal_finish() -> ! {
    crate::kernel::drivers::hda::emergency_quiesce();
    let Some(mut screen_guard) = lib::term::try_term() else {
        crate::compact_println!("Fatal: console is busy");
        arch::halt_forever();
    };
    let screen = &mut *screen_guard;
    lib::screenln!(screen);
    lib::compact_screenln!(screen, "{}", crate::build_info::VersionBanner);
    crate::kernel::stacktrace::stack_trace(screen);
    drop(screen_guard);

    if x86::interrupts_enabled() {
        crate::kernel::klog::sync_live();
    }

    crate::fbcon::panic_present();
    arch::halt_forever();
}

/// Provide the ISA DMA driver with the platform boot pool.
fn install_isa_dma_memory() {
    static DMA: phys_mm::LowDmaMemory = phys_mm::LowDmaMemory {
        reserve: |layout| {
            let storage = arch::boot_mem::allocate_permanent(layout).ok()? as usize;
            let physical = storage.checked_sub(paging2::KERNEL_BASE)?
                .checked_add(paging2::KERNEL_PHYS)?;
            Some((storage, (physical / PAGE_SIZE) as u64))
        },
        unmap: arch::arch_unmap_kernel_image_pages,
    };
    phys_mm::install_low_dma_memory(&DMA);
}
