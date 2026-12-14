//! RetroOS kernel — a pure library over the `arch_abi::Core` trait.
//!
//! The kernel is generic over its arch backend: every function that touches
//! the machine takes `machine: &mut A` with `A: Core`, and thread state
//! carries `Vcpu<A>` / `A::Fx`. No backend crate is linked here —
//! composition happens in the ENTRY crates, which pick the backend and call
//! `startup`:
//!
//!   * `entry-metal` — arch-metal (real x86), linked with `entry.asm` into kernel.elf.
//!   * `entry-hosted` — arch-interp (tcg or kvm engine), consumed by the retroos-host and retroos-play binaries.
//!
//! Host-side glue (platform probe, log sinks, symbolizers) is injected by the
//! entries through plain function hooks — no `cfg` anywhere in this crate.

#![no_std]
#![recursion_limit = "512"] // pinned-init expands each field of DosState recursively.
#![feature(optimize_attribute)]
#![feature(thread_local)]

extern crate alloc;

// The bare-metal entry glue lives with the kernel but is inherently 32-bit
// x86 (the `boot_kernel` crt0 called by `entry.asm`, the GOP fbcon console,
// and the metal linker symbols). It compiles ONLY for the metal target
// (`target_arch = "x86"`); the hosted build (x86-64) is an ordinary binary
// whose `main.rs` composes the interp backend. This is an ARCHITECTURE gate,
// not a backend feature — there is no `hosted` cfg anywhere in the kernel.
#[cfg(target_arch = "x86")]
extern crate arch_metal as arch;

#[cfg(target_arch = "x86")]
#[path = "arch/boot.rs"]
mod boot;

#[cfg(target_arch = "x86")]
#[path = "arch/fbcon.rs"]
pub mod fbcon;

// The kernel tree. Public: the entry crates compose from it (startup,
// event_loop, thread creation, the Linux ELF loader, kpipe, ...).
pub mod build_info;
pub mod kernel;

#[cfg_attr(not(target_arch = "x86"), allow(dead_code))]
mod multiboot;

// The terminal's framebuffer scanout lives in the kernel tree; re-exported here
// because `kernel/src/arch/` sits outside that tree and reaches it as
// `crate::term` (fbcon.rs attaches the framebuffer).
pub(crate) use kernel::term;
// The console macros live in `lib`; re-exporting them at the crate root makes
// both bare `println!` (crate-wide, via this 2018 path import) and the explicit
// `crate::compact_println!` / `crate::compact_dbg_println!` paths the kernel uses resolve.
pub use lib::{
    compact_dbg_println, compact_println, compact_screenln, dbg_print, dbg_println, print,
    println, screenln, BootConfig, ComPort, Irq, KeyEvent, Ps2Decoder,
};

// Backend-neutral data types. Kernel byte-transfer policy is composed below.
pub use arch_abi::{
    Frame64, Regs, UserMode, Vcpu,
    LOW_MEM_BASE, PAGE_SIZE, RawPage,
};

/// Decoded guest event inside the kernel. `arch_abi::KernelEvent` carries only
/// raw hardware exits (`Irq`, `Exception`, `SoftInt`, `Syscall`); `gp_monitor`
/// and Ring-3 DOS.DLL expand `#GP` into `Hlt`/`In`/`Out`/`Ins`/`Outs` here.
#[derive(Copy, Clone, Debug)]
pub enum KernelEvent {
    Irq,
    PageFault { addr: u64 },
    Exception(u8),
    SoftInt(u8),
    Syscall,
    Hlt,
    In { port: u16, size: instruction::IoSize },
    Out { port: u16, size: instruction::IoSize },
    Ins { size: instruction::IoSize, rep: bool, addr32: bool },
    Outs { size: instruction::IoSize, rep: bool, addr32: bool },
    Fault,
}

impl KernelEvent {
    pub fn from_arch(ev: arch_abi::KernelEvent, regs: &Regs) -> Self {
        match ev {
            arch_abi::KernelEvent::Irq => Self::Irq,
            arch_abi::KernelEvent::Syscall if regs.int_num == 3 => Self::SoftInt(3),
            arch_abi::KernelEvent::Syscall => Self::Syscall,
            arch_abi::KernelEvent::Exception(14) => Self::PageFault { addr: regs.cr2 },
            arch_abi::KernelEvent::Exception(13) if regs.mode() != arch_abi::UserMode::Mode64 && regs.err_code == 0 => Self::Fault,
            arch_abi::KernelEvent::Exception(v) => Self::Exception(v),
        }
    }
}

pub struct FmtEvent(pub KernelEvent);

impl compact_fmt::Format for FmtEvent {
    fn format(&self, out: &mut dyn compact_fmt::Write, _: compact_fmt::FormatSpec) -> compact_fmt::Result {
        let size = |s: instruction::IoSize| match s {
            instruction::IoSize::Byte => "Byte",
            instruction::IoSize::Word => "Word",
            instruction::IoSize::Dword => "Dword",
        };
        match self.0 {
            KernelEvent::Irq => out.write_str("Irq"),
            KernelEvent::PageFault { addr } => compact_fmt::write!(out, "PageFault {{ addr: {} }}", addr),
            KernelEvent::Exception(n) => compact_fmt::write!(out, "Exception({})", n),
            KernelEvent::SoftInt(n) => compact_fmt::write!(out, "SoftInt({})", n),
            KernelEvent::Syscall => out.write_str("Syscall"),
            KernelEvent::Hlt => out.write_str("Hlt"),
            KernelEvent::In { port, size: op } => compact_fmt::write!(out, "In {{ port: {}, size: {} }}", port, size(op)),
            KernelEvent::Out { port, size: op } => compact_fmt::write!(out, "Out {{ port: {}, size: {} }}", port, size(op)),
            KernelEvent::Ins { size: op, rep, addr32 } => compact_fmt::write!(out, "Ins {{ size: {}, rep: {}, addr32: {} }}", size(op), rep, addr32),
            KernelEvent::Outs { size: op, rep, addr32 } => compact_fmt::write!(out, "Outs {{ size: {}, rep: {}, addr32: {} }}", size(op), rep, addr32),
            KernelEvent::Fault => out.write_str("Fault"),
        }
    }
}

/// Kernel operations execute on an `arch_abi::Core` without `GuestBytes`.
pub trait Core: arch_abi::Core {}
impl<A: arch_abi::Core> Core for A {}

pub use kernel::startup::startup;
pub use kernel::platform::{set_host_env, DebugSink, HostEnv};
pub use kernel::portio::{install_portio, PortIo};
pub use kernel::net::{install_socket_backend, socket_backend_installed, SocketHooks};

/// Hosted: the machine has no text aperture, so the terminal keeps its grid
/// and mirrors nowhere. Output reaches stdout through the log sink.
///
/// This used to leak a 4000-byte scratch buffer and point the terminal at it,
/// purely so `clear`/`scroll`/`putchar` had somewhere legal to write — a
/// fabricated VGA aperture that nothing ever read. A terminal that owns its
/// grid needs no such thing.
pub fn host_console_init() {
    lib::term::term().set_aperture(None);
}

// Metal linker symbols. Stacks and their guard pages live at the tail of .bss
// (see kernel.ld); only their addresses matter to Rust, so they're opaque
// externs. Metal entry (`boot.rs`) unmaps the guard pages so a kernel-stack
// overflow takes a clean #PF. x86-only: the hosted process uses std's stack.
#[cfg(target_arch = "x86")]
unsafe extern "C" {
    pub static KERNEL_STACK_GUARD: u8;
    pub static KERNEL_STACK: u8;
    pub static KERNEL_STACK_TOP: u8;
    pub static ARCH_STACK_GUARD: u8;
    pub static ARCH_STACK: u8;
    pub static ARCH_STACK_TOP: u8;
}
