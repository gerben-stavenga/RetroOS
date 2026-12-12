//! Independent hosted x86 backend implementing arch-abi.
//! TCG implements the contract in the host; KVM runs arch-x86 in the VM.

pub use lib::{Irq, KeyEvent, Ps2Decoder};

// Exactly one execution engine must be selected (`tcg` is the default feature).
#[cfg(all(feature = "tcg", feature = "kvm"))]
compile_error!("features `tcg` and `kvm` are mutually exclusive engine selections \
                (build the kvm engine with `--no-default-features --features kvm`)");
#[cfg(not(any(feature = "tcg", feature = "kvm")))]
compile_error!("select an execution engine: feature `tcg` (default) or `kvm`");
#[cfg(all(feature = "kvm", not(target_os = "linux")))]
compile_error!("the `kvm` engine requires Linux (/dev/kvm)");

mod backend;
#[cfg(feature = "tcg")]
mod calls;
#[cfg(feature = "tcg")]
mod cpu;
#[cfg(feature = "tcg")]
mod desc;
#[cfg(feature = "tcg")]
mod fixed_pages;
mod devices;
mod engine;
mod net;
#[cfg(feature = "kvm")]
mod kvm;
mod machine;

#[cfg(feature = "tcg")]
mod paging;
#[cfg(feature = "kvm")]
use kvm::paging;
mod phys;
mod screendump;
mod space;
#[cfg(feature = "tcg")]
mod sysdesc;
mod tty;
mod vcpu;
mod vga;

// --- Public surface: `Interp` (`arch_abi::Core`) + hosted entry/harness hooks ---
pub use backend::Interp;
pub use vcpu::boot;
pub mod suite_control;

pub use machine::{
    install_input_sink, inb, inl, insw, inw, now, outb, outl, outsw, outw, post_irq,
};

/// Host CPU timestamp for diagnostic timings.
#[inline]
pub fn cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    { unsafe { core::arch::x86_64::_rdtsc() } }
    #[cfg(not(target_arch = "x86_64"))]
    { 0 }
}

pub use tty::enter_raw_mode;
pub use devices::{attach_audio, register_rtc};
pub use net::{
    host_sock_accept, host_sock_bind, host_sock_close, host_sock_connect,
    host_sock_getpeername, host_sock_getsockname, host_sock_listen, host_sock_recvfrom,
    host_sock_sendto, host_sock_setsockopt, host_sock_shutdown, host_sock_socket,
    install_native_sockets,
};
pub use screendump::{
    enable_live as enable_live_console, request as request_vga_dump, set_dump_path,
    write_suite_frame,
};
pub use vga::{publish as publish_frame, recycle_frame, take_frame};
pub use phys::{boot_paging_frames, frame_layout, ram as physical_ram};

#[cfg(any(test, feature = "kvm"))]
pub(crate) use space::AddressSpace;
#[cfg(test)]
pub(crate) use vcpu::mem;
#[cfg(test)]
extern crate self as retroos_arch_interp;
#[cfg(test)]
#[path = "../tests/mmu.rs"]
mod mmu_tests;
#[cfg(test)]
pub(crate) use mmu_tests::test_memory;
