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
pub(crate) mod elf;
pub(crate) mod exec;
pub(crate) mod exec_ctx;
#[path = "core_bios.rs"]
pub(crate) mod bios_display;
pub(crate) mod sched;
pub(crate) mod alarm;
pub(crate) mod serial_control;
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub(crate) mod serial_log;
pub mod startup;
pub(crate) mod thread;
pub(crate) mod user_int;
pub(crate) mod text;
pub(crate) mod locale;

// ── Machine policy: what this box is, who owns the console, what it may do ─
pub(crate) mod focus;
pub(crate) mod gp_monitor;
pub(crate) mod gui;
pub(crate) mod osd_profile;
mod event_profile;
pub(crate) mod io_policy;
pub mod irq_dispatch;
pub mod platform;

// ── Diagnostics ─────────────────────────────────────────────────────────
pub mod klog;
pub(crate) mod clock;
pub(crate) mod osd;
#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub(crate) mod stacktrace;

// ── Kernel APIs the personalities call: one surface per resource class ───
pub(crate) mod block;
pub(crate) mod cache;
pub(crate) mod channel;
pub(crate) mod console;
pub mod display;
pub(crate) mod keyboard;
pub(crate) mod kpipe;
pub(crate) mod net;
pub(crate) mod random;
pub(crate) mod firmware;
pub(crate) mod wifi;
pub(crate) mod qrtr;
pub(crate) mod qmi;
pub(crate) mod htc;
pub(crate) mod htt;
pub(crate) mod wmi;
pub(crate) mod pci;
pub(crate) mod portio;
pub(crate) mod midi_bank;
pub(crate) mod term;
pub mod sound;
pub mod media;
pub mod vfs;
pub(crate) mod dos_drives;
// pipe.rs moved to crate root (shared between arch and kernel)

// ── Implementations below those APIs ────────────────────────────────────
pub(crate) mod drivers;
pub(crate) mod fs;

// ── Personalities ───────────────────────────────────────────────────────
pub(crate) mod dos;
pub(crate) mod linux;
// pub(crate) mod os2;
pub(crate) mod os_syscall;
pub(crate) mod windows;

pub mod mount_config;
pub(crate) mod user_config;

pub(crate) mod mount_editor;

// Physical allocation policy lives in `arch-metal`'s Ring-1 runtime on metal,
// and via its standalone `physical_memory` crate on hosted builds.
#[cfg(target_arch = "x86")]
pub use arch_metal::phys_mm;
#[cfg(not(target_arch = "x86"))]
pub use physical_memory as phys_mm;

pub(crate) mod memory;

#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
pub(crate) mod parallel;
