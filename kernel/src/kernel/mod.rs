//! Ring-1 OS kernel
//!
//! Policy, scheduling, syscalls, filesystems, DOS emulation — everything
//! that gives the system meaning but doesn't require hardware privilege.
//!
//! Three layers, and the dependency arrows only ever point down:
//!
//!   * personalities (`dos`, `linux`) — the ABIs user code sees
//!   * this module — policy, and the driver/fs APIs both personalities reuse
//!   * `drivers` / `fs` — the concrete hardware and on-disk formats

// ── Execution: threads, scheduling, address spaces, loading ──────────────
pub mod elf;
pub mod exec;
pub mod exec_ctx;
#[path = "core_bios.rs"]
pub mod bios_display;
pub mod sched;
pub(crate) mod alarm;
pub mod serial_control;
pub mod serial_log;
pub mod startup;
pub mod thread;
pub(crate) mod user_int;
pub mod text;
pub mod locale;

// ── Machine policy: what this box is, who owns the console, what it may do ─
pub mod focus;
pub mod gp_monitor;
pub mod gui;
pub(crate) mod osd_profile;
pub(crate) mod voodoo_profile;
mod event_profile;
pub mod io_policy;
pub mod irq_dispatch;
pub mod platform;

// ── Diagnostics ─────────────────────────────────────────────────────────
pub mod klog;
pub mod clock;
pub mod osd;
pub mod stacktrace;

// ── Kernel APIs the personalities call: one surface per resource class ───
pub mod block;
pub(crate) mod cache;
pub mod channel;
pub mod console;
pub mod display;
pub mod keyboard;
pub mod kpipe;
pub mod net;
pub mod random;
pub mod firmware;
pub mod wifi;
pub mod qrtr;
pub mod qmi;
pub mod htc;
pub mod htt;
pub mod wmi;
pub mod pci;
pub mod portio;
pub mod midi_bank;
pub mod term;
pub mod sound;
pub mod media;
pub mod vfs;
pub mod dos_drives;
// pipe.rs moved to crate root (shared between arch and kernel)

// ── Implementations below those APIs ────────────────────────────────────
pub mod drivers;
pub mod fs;

// ── Personalities ───────────────────────────────────────────────────────
pub mod dos;
pub mod linux;
pub mod os2;
pub mod os_syscall;
pub mod windows;

pub mod mount_config;
pub mod user_config;

pub mod mount_editor;

// Physical allocation policy is a kernel library shared with boot consumers.
pub use physical_memory as phys_mm;

pub mod memory;

pub mod parallel;
