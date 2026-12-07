//! DOS/DPMI personality — MS-DOS compatible execution environment with a
//! DPMI 0.9 host layered on top.
//!
//! Built on top of the `machine` layer which owns the virtual 8259/8253/8042
//! and VGA register set, and `arch::monitor` which decodes #GP-faulting
//! sensitive instructions. This module provides the public surface; the
//! INT-handler implementation lives in `dos.rs`, the DPMI extender in
//! `dpmi`, the VFS bridge in `dfs.rs`, the virtual PC machine in
//! `machine.rs`, and XMS/EMS/UMA in their own files.
//!
//! DOS always boots from a COW template containing the Rust substitute BIOS.
//! Native video firmware is not part of a DOS address space; a native `FullscreenVga`
//! delegates only physical display operations to the kernel-owned
//! `BiosDisplayWorkspace`.

extern crate alloc;
use arch_abi::eflags;
use alloc::{alloc::{Layout, handle_alloc_error}, boxed::Box, vec::Vec};
use pinned_init::{InPlaceInit, init, init_zeroed};

/// Track whether we're currently running in a hardware IRQ context.
pub(crate) static IN_HW_IRQ_CONTEXT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Returns true if a DOS/DPMI trace line should fire: the shared runtime trace
/// gate is on ([`crate::kernel::startup::trace_enabled`] — toggled by the F12
/// monitor or bracketed by COMMAND.COM via INT 31h AH=02/03) and we are not
/// inside a hardware IRQ.
#[inline]
fn should_trace() -> bool {
    crate::kernel::startup::trace_enabled()
        && !IN_HW_IRQ_CONTEXT.load(core::sync::atomic::Ordering::Relaxed)
}

macro_rules! dos_trace {
    (force $($arg:tt)*) => {{}};
    ($($arg:tt)*) => {{}};
}

pub(crate) mod cpu_pacing;
mod bios;
pub(crate) use bios::{Bda, BdaVideo};
mod dpmi;
use crate::kernel::dos_drives as dfs;
mod machine;
pub(crate) use machine::AudioDevices;
pub(crate) use machine::vvoodoo::VoodooOutput;
mod present;
pub(crate) mod planar;
// The DOS ABI core (INT 21h/33h services). Named `dosabi` rather than `dos` so
// it does not shadow its parent module; `dos` stays a local alias for the many
// in-file references.
#[path = "dos.rs"]
mod dosabi;
use self::dosabi as dos;
pub(crate) use self::dosabi::dos_dll_data_addr;

/// Write `SharedLockedStack` to `DosDllData` in Ring-3 `.bss`.
pub(super) fn write_locked_stack<A: crate::Core>(machine: &mut A, ls: &dos_abi::SharedLockedStack) {
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (ls as *const dos_abi::SharedLockedStack).cast::<u8>(),
            core::mem::size_of::<dos_abi::SharedLockedStack>(),
        )
    };
    machine.copy_to(
        dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, locked_stack)),
        bytes,
    );
}

/// Enter Ring-3 `DOS.DLL` (`dos_user_irq_entry`) to run a mode-transition or IRQ op.
pub(super) fn enter_user_irq<A: crate::Core>(machine: &mut A, regs: &mut Regs, op: u32, arg: u32) {
    let hdr = dos::dos_dll_header();
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (regs as *const Regs).cast::<u8>(),
            core::mem::size_of::<Regs>(),
        )
    };
    machine.copy_to(u64::from(hdr.irq_ctx), bytes);
    *regs = Regs::empty();
    regs.frame.rip = u64::from(dos_abi::DOS_DLL_BASE + dos_abi::DLL_IRQ_ENTRY_OFF);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rflags = u64::from(eflags::IF_FLAG | 0x2);
    regs.frame.rsp = u64::from(hdr.irq_stack_top);
    regs.frame.ss = u64::from(arch_abi::USER_DS);
    regs.ds = u64::from(arch_abi::USER_DS);
    regs.es = u64::from(arch_abi::USER_DS);
    regs.fs = u64::from(arch_abi::USER_DS);
    regs.gs = u64::from(arch_abi::USER_DS);
    regs.rcx = u64::from(op);
    regs.rdx = u64::from(arg);
}

/// Push a 16-bit or 32-bit PM IRET frame (`EIP, CS, EFLAGS`) onto `regs.SS:ESP`.
pub(super) fn push_iret_frame<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
    frame_use32: bool,
    eip: u32,
    cs: u16,
    flags: u32,
) {
    let ss = regs.frame.ss as u16;
    let base = dpmi::seg_base(ldt, ss);
    let stack_is_32 = dpmi::seg_is_32(ldt, ss);
    let frame_size: u32 = if frame_use32 { 12 } else { 6 };
    let sp_in = regs.sp32();
    let sp = if stack_is_32 {
        sp_in.wrapping_sub(frame_size)
    } else {
        (sp_in & !0xFFFF) | ((sp_in as u16).wrapping_sub(frame_size as u16) as u32)
    };
    let eff_sp = if stack_is_32 { sp } else { sp & 0xFFFF };
    let addr = base.wrapping_add(eff_sp);
    if frame_use32 {
        machine.write::<u32>(addr as u64, eip);
        machine.write::<u32>(addr.wrapping_add(4) as u64, cs as u32);
        machine.write::<u32>(addr.wrapping_add(8) as u64, flags);
    } else {
        machine.write::<u16>(addr as u64, eip as u16);
        machine.write::<u16>(addr.wrapping_add(2) as u64, cs);
        machine.write::<u16>(addr.wrapping_add(4) as u64, flags as u16);
    }
    regs.set_sp32(sp);
}

/// Pop a 16-bit or 32-bit PM IRET frame (`EIP, CS, EFLAGS`) from `regs.SS:ESP`.
pub(super) fn pop_iret_frame<A: crate::Core>(
    machine: &mut A,
    ldt: &[u64],
    regs: &mut Regs,
    frame_use32: bool,
) -> (u32, u16, u32) {
    let ss = regs.frame.ss as u16;
    let base = dpmi::seg_base(ldt, ss);
    let stack_is_32 = dpmi::seg_is_32(ldt, ss);
    let frame_size: u32 = if frame_use32 { 12 } else { 6 };
    let sp_in = regs.sp32();
    let eff_sp = if stack_is_32 { sp_in } else { sp_in & 0xFFFF };
    let addr = base.wrapping_add(eff_sp);
    let frame = if frame_use32 {
        (
            machine.read::<u32>(addr as u64),
            machine.read::<u32>(addr.wrapping_add(4) as u64) as u16,
            machine.read::<u32>(addr.wrapping_add(8) as u64),
        )
    } else {
        (
            machine.read::<u16>(addr as u64) as u32,
            machine.read::<u16>(addr.wrapping_add(2) as u64),
            machine.read::<u16>(addr.wrapping_add(4) as u64) as u32,
        )
    };
    let new_sp = if stack_is_32 {
        sp_in.wrapping_add(frame_size)
    } else {
        (sp_in & !0xFFFF) | ((sp_in as u16).wrapping_add(frame_size as u16) as u32)
    };
    regs.set_sp32(new_sp);
    frame
}

pub use machine::vsb::SbDevice;
pub use machine::vga::physical_vga_present;
pub(crate) use machine::vga::release_fullscreen;
pub(crate) use machine::vga::{scanout_epoch};
use crate::kernel::bios_display::{DosVideo, EmulatedVga};
/// FS-layout policy: DOS C: → this VFS subtree. Set once at boot from
/// BootConfig.c_root; read by the DN/CONFIG launch paths.
pub use dfs::{c_root, set_c_root};
pub(crate) use dfs::{configure_c_root, DFS_PATH_MAX, vfs_to_dos, extra_drive_prefix, drive_available};
pub(crate) use dos::sync_dfs_from_dll;

/// Look up `KEY` in a DOS environment block (the RETROOS.INI master
/// env). Startup reads boot policy out of it — `SB_AUDIO=` — before any
/// guest exists.
pub fn config_var<'a>(env: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    machine::env_var(env, key)
}


// Stub array / slot table / IRQ-stack constants live in `dos.rs` (alongside
// the INT handlers that own them); the `dpmi` sibling module also reads them
// when wiring PM↔RM control flow. Re-import here so both can write
// `crate::kernel::dos::STUB_BASE` (etc.) regardless of which submodule
// physically defines the constant.
use dos::{
    ControlSlot, ROM_BASE, ROM_SEG,
    host_stack_base, host_stack_size,
    EXC_STACK_TOP, EXC_STACK_SLOT,
};

use crate::kernel::thread;
use crate::Regs;

const TF_USER: u8 = 1;
const TF_LEARNING: u8 = 2;
const TF_DELAY: u8 = 4;

/// Per-launch compatibility policy supplied by COMMAND.COM, not inferred by name.
#[derive(Clone, Copy)]
pub struct LaunchPolicy {
    pub viopl: u8,
    pub cpu_percent: u8,
    pub xms32k: bool,
    /// A program forked by the outer COMMAND.COM may run nested /C shells.
    pub tsr_session: bool,
}

impl Default for LaunchPolicy {
    fn default() -> Self { Self { viopl: 1, cpu_percent: 0, xms32k: false, tsr_session: false } }
}

impl LaunchPolicy {
    /// Synth INT 31h: CL selects virtual IOPL; CH bit 0 limits XMS reports.
    /// CX bits 10..15 carry CPU percent / 5; bit 9 remains in-place EXEC.
    /// Zero leaves environment policy in charge.
    pub fn from_synth(cx: u16) -> Self {
        Self {
            viopl: match cx as u8 { 2 => 2, 3 => 3, _ => 1 },
            xms32k: cx & 0x0100 != 0,
            cpu_percent: match (cx >> 10) as u8 { n @ 1..=20 => n * 5, _ => 0 },
            tsr_session: false,
        }
    }
}

/// DOS-specific thread state: virtual hardware machine + DOS personality + optional DPMI.
///
/// Split into three logical groups:
///   - `pc`: PC machine virtualization (VGA/VBE, Sound Blaster/DMA/GUS/MPU/UART,
///     Voodoo, mouse, A20 gate, e0 scancode-prefix latch). Shared by both DOS and DPMI.
///   - DOS personality fields (flattened): PSP tracking, DTA, heap/free segment,
///     XMS/EMS state, FindFirst/FindNext state, exec-parent chain.
///   - `dpmi`: optional DPMI protected-mode state (LDT, memory blocks, callbacks).
pub struct DosState<A: crate::Core> {
    /// Policy-free PC machine state: virtual 8259 PIC, 8253 PIT, PS/2 keyboard,
    /// VGA register set, A20 gate, HMA page tracking.
    ///
    /// Boxed: `PcMachine` is tens of KB of device state (VGA, GUS, the Voodoo)
    /// and `DosState` is built by value on the 64 KB kernel stack every time a
    /// program is exec'd. Inline, construction alone hits the guard page.
    pub pc: alloc::boxed::Box<machine::PcMachine>,

    pub heap_base_seg: u16,
    /// Last child termination status (INT 21h/AH=4Dh): AL = code, AH = type.
    pub last_child_exit_status: u16,
    /// Hardware/OS-owned state suspended across in-process nested DOS `EXEC`
    /// (`SYS_MODIFY_LDT` ops 5/6). All DOS-level state (PSP, MCB, IVT, DTA,
    /// `pm_vectors`, `DosExecParent` frames) lives in Ring-3 `DOS.DLL`.
    pub exec_scopes: alloc::vec::Vec<KernelExecScope>,
    /// A DOS session begun by the outer /C or /B shell. Nested interpreters
    /// EXEC in this address space so resident code and interrupt hooks remain
    /// visible until the launched program exits.
    pub tsr_session: bool,
    pub cpu_pacer: cpu_pacing::CpuPacer,
    pub cpu_limit_override: u8,
    pub bios_clock: Option<(u32, u64)>,

    /// DOS File System wrapper — sole DOS↔VFS translator.
    /// Tracks cwd in DOS form (uppercase, backslashes, no drive/root).
    pub dfs: dfs::DfsState,

    /// PMDOS infrastructure — always present, independent of whether a DPMI
    /// client has entered. Hosts the LDT (with kernel-owned slots populated
    /// at thread init) and the PM interrupt-vector table (default-filled with
    /// vector-stub entries). A DPMI client layers its CLIENT_CS/DS/SS plus
    /// dynamic allocations on top; `dos.dpmi.is_some()` marks that layering.
    pub ldt: alloc::boxed::Box<[u64; dpmi::LDT_ENTRIES]>,
    pub ldt_alloc: [u32; dpmi::LDT_ENTRIES / 32],

    /// Whether a DPMI protected-mode client is active on this thread. All
    /// per-client DPMI state (including the Ring-3 VIF learning map) lives in
    /// `DOS.DLL`.
    pub dpmi_active: bool,
    /// Virtual-IF counters `(windows, 0, carrier_traps, native_steps)`.
    vif_stats: [u32; 4],

    /// Kernel-owned reasons the physical CPU must run with TF set. Guest TF
    /// lives in `Regs::user_tf`; the live EFLAGS bit is only their projection.
    pub(super) tf_sources: u8,

    /// PMDOS short-circuit for INT 21 from PM. When set, `pm_vectors[0x21]`
    /// targets `SLOT_PMDOS_INT21` instead of the generic vector stub —
    /// the kernel services INT 21 with PM regs intact, so DS:DX with a
    /// high-base PM-block selector resolves correctly via LDT lookup
    /// instead of being silently truncated by an RM-paragraph translation.
    /// Default-on for 16-bit DPMI clients (Borland's `dpmiload` etc.);
    /// 32-bit clients (DJGPP via CWSDPMI) marshal explicitly via INT 31
    /// 0300 and don't need this — leaving it off for them keeps spec-strict
    /// reflect-to-RM behaviour for INT 21 hooks installed in the IVT.
    pub pm_dos: bool,
    /// Pre-burst guest `Regs` while Ring-3 `DOS.DLL` (`dos_burst_run`) is
    /// interpreting a VGA/GUS port-output or planar-VGA write burst.
    burst_saved_regs: Option<Regs>,
    _marker: core::marker::PhantomData<fn(&mut A)>,
}

/// Allocate a zero-filled LDT on the heap. 64KB; we use a `vec![0; N]` route
/// because `Box::new([0u64; N])` materializes the array on the stack first
/// and overflows the kernel stack, whereas `vec!` uses the `alloc_zeroed`
/// specialization for primitives and never touches the stack.
pub(crate) fn fresh_ldt() -> alloc::boxed::Box<[u64; dpmi::LDT_ENTRIES]> {
    alloc::vec![0u64; dpmi::LDT_ENTRIES]
        .into_boxed_slice()
        .try_into()
        .expect("LDT size mismatch")
}

impl<A: crate::Core> DosState<A> {
    pub fn new_boxed(machine: &mut A, vga: DosVideo) -> Box<Self> {
        let ldt = fresh_ldt();
        Box::init(init!(Self {
            pc: machine::PcMachine::new_boxed(machine, vga),
            heap_base_seg: 0xA000,
            last_child_exit_status: 0,
            exec_scopes: alloc::vec::Vec::new(),
            tsr_session: false,
            cpu_pacer: cpu_pacing::CpuPacer::default(),
            cpu_limit_override: 0,
            bios_clock: None,
            dfs: dfs::DfsState::new(),
            ldt,
            ldt_alloc <- init_zeroed(),
            dpmi_active: false,
            vif_stats: [0; 4],
            tf_sources: 0,
            pm_dos: false,
            burst_saved_regs: None,
            _marker: core::marker::PhantomData,
        }))
        .unwrap_or_else(|_| handle_alloc_error(Layout::new::<Self>()))
    }

    /// Process a raw PS/2 scancode — queue as virtual keyboard IRQ.
    pub fn process_key(&mut self, machine: &mut A, regs: &mut Regs, key: crate::KeyEvent) {
        machine::queue_irq(machine, &mut self.pc, regs, crate::Irq::Key(key));
    }

    /// Per-thread cleanup at exit: free EMS-backed pages, drop XMS/EMS
    /// state. The screen snapshot is handled by `suspend`, which `exit_thread`
    /// calls separately before `arch_user_clean` unmaps the 0xA0000
    /// framebuffer. Called from `thread::exit_thread`.
    pub fn on_exit(&mut self, machine: &mut A, regs: &mut Regs, capture_vga: bool) {
        planar::uninstall(machine);
        self.exec_scopes.clear(); // Release descriptors owned by suspended EXEC scopes.
        if capture_vga {
            // The live aperture belongs to this address space. Complete the
            // detached snapshot before the address space disappears. Normal
            // DOS return has already moved NativeVga directly and deliberately
            // skips this readback path.
            self.pc.vga.capture_address_space_vram();
        }
        // Hand the single global ISA-DMA pool back; a dying thread that
        // armed SB DMA must not poison it for the next program.
        self.pc.audio.lock().sb.release_dma_pool(machine, regs);
        // Unmap EMS page-frame aliases (0xD0000..0xDFFFF) and all Ring-3
        // extended-memory + physical-device mappings owned by this process.
        crate::kernel::memory::reset(machine, 0xD0, 16);
        release_dll_extmem(machine, None);
        let pc = &mut self.pc;
        pc.audio.lock().gus.reset(machine, &mut pc.irq_lines);
        pc.audio.lock().mpu.reset();
        pc.audio.lock().spk.reset();
    }

    /// Called by the context-switch code when this thread becomes the running
    /// DOS thread. Restores its shared VGA store and points LDTR at its LDT.
    /// Keeps the LDT layout private to the dos
    /// module — external code never touches `self.ldt`.
    pub fn on_resume(&mut self, machine: &mut A) {
        self.pc.audio.lock().sb.sb_resume(machine, &mut self.pc.dma);
        self.pc.vga.resume_vram(machine);
        machine.load_ldt(&self.ldt[..]);
        planar::install(machine, &self.pc.vga);
        machine.write::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, last_child_status)), self.last_child_exit_status);
    }

    /// Called when the thread loses focus. Snapshots the VGA framebuffer +
    /// register set so the screen can be repainted on materialize. Emulated
    /// VRAM is saved by the execution switch, independently of display focus.
    pub(super) fn release_display(
        &mut self,
        machine: &mut A,
        bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    ) -> crate::kernel::display::DisplayHandoff {
        let display = machine::vga::release_fullscreen(
            &mut self.pc.vga, machine, bios_workspace);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
        display
    }

    /// Called when the thread regains focus. Repaints the VGA framebuffer
    /// from the suspend snapshot. CPU-binding side effects live in
    /// `on_resume` and happen on every swap-in regardless of focus.
    pub(super) fn acquire_display_restore(
        &mut self,
        machine: &mut A,
        bios_workspace: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        display: crate::kernel::display::DisplayHandoff,
    ) {
        machine::vga::acquire_fullscreen(
            &mut self.pc.vga, machine, bios_workspace, display);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
    }

    /// Acquire a handoff while preserving the adapter's current state. Unlike
    /// `materialize`, this deliberately discards the receiver's recovery
    /// image and performs no mode set or framebuffer restore.
    pub(super) fn acquire_display_replace(
        &mut self,
        machine: &mut A,
        bios_workspace: &crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        display: crate::kernel::display::DisplayHandoff,
    ) {
        machine::vga::acquire_fullscreen_replace(&mut self.pc.vga, machine, bios_workspace, display);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
    }

    pub(crate) fn adopt_child_video(
        &mut self,
        machine: &mut A,
        bios_workspace: &crate::kernel::bios_display::BiosDisplayWorkspace<A>,
        video: DosVideo,
        bios_video: BdaVideo,
    ) {
        self.pc.vga.acquire_parent_replace(machine, bios_workspace, video, bios_video);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
    }

}

/// Minimal kernel-owned execution scope suspended across an in-process nested
/// DOS `EXEC` (`SYS_MODIFY_LDT` ops 5/6). Contains only host FDs, hardware LDT,
/// VIF/PM routing, CPU pacing, and window visibility — zero DOS structures.
pub struct KernelExecScope {
    pub(crate) files: thread::SavedFdTable,
    pub ldt: alloc::boxed::Box<[u64; dpmi::LDT_ENTRIES]>,
    pub ldt_alloc: [u32; dpmi::LDT_ENTRIES / 32],
    pub dpmi_active: bool,
    pub pm_dos: bool,
    pub cpu_pacer: cpu_pacing::CpuPacer,
    pub cpu_limit_override: u8,
    pub window_hidden: bool,
}

/// Translate a `seg:off` client pointer to a flat linear address.
///
/// All callers run inside our DOS handlers (`int_21h` etc.), reached via
/// the V86 dispatch — both real V86 callers (DOS .COM/.EXE) and PM
/// callers reflected through `reflect_int_to_real_mode`. By the time we
/// reach a handler the regs are VM86, so `seg` is a paragraph.
///
/// Resolve a (seg, off) buffer address to a linear address. Mode-aware:
/// in PM, `seg` is an LDT/GDT selector — look up the descriptor base.
/// In VM86 it's an RM paragraph — shift by 4. The two paths only diverge
/// for the 16-bit-DPMI PMDOS short-circuit (`pmdos_int21_handler`), where
/// the DOS handler runs with PM regs and high-base PM selectors as buffer
/// pointers; the regular reflect-to-RM path always reaches the handler in
/// VM86 with RM-paragraph regs.
/// THE one place a guest (segment-or-selector : offset) pair becomes a flat
/// linear address. VM86 uses `seg<<4` with the A20 fold; PM walks the LDT for
/// base+limit. Downstream the linear is used with the flat `regs.read/write/
/// slice` memory API.
#[inline]
fn seg_offset<A: crate::Core>(dos: &thread::DosState<A>, regs: &Regs, seg: u16, off: u32) -> u32 {
    if regs.mode() == crate::UserMode::VM86 {
        let lin = ((seg as u32) << 4).wrapping_add(off & 0xFFFF);
        // A20 is permanently wrapped (force line 20 low): the HMA
        // (FFFF:0010..FFFF:FFFF) folds back over the first 64 KiB, the faithful
        // A20-off default. A VM86 guest can't use a real HMA (we report none)
        // nor unreal mode, so there is nothing to gate on — see machine::new.
        lin & !(1 << 20)
    } else {
        // PM client: resolve the buffer selector through its LDT base. This is
        // why PMDOS services 16-bit DPMI INT 21 in PM rather than reflecting to
        // RM: Borland issues buffered calls bare from PM with selector pointers
        // (confirmed: INT 21 AH=3Dh open, DS:DX=008F:149B = the filename). A
        // reflect would hand RM-DOS the selector *value* as a segment (DPMI
        // §host must not translate selectors — feedback_dpmi_host_no_seg_xlate),
        // dereferencing garbage. Servicing in PM lets `seg_base` find the buffer.
        let limit = dpmi::seg_limit(&dos.ldt[..], seg);
        if off > limit {
            // Offset past the segment limit — a #GP on real silicon. Surface it
            // (hard #GP delivery is a follow-up; today the access proceeds and
            // an unmapped linear still faults via #PF).
            dos_trace!("[DOS] sel {:04X}:{:X} past limit {:X}", seg, off, limit);
        }
        dpmi::seg_base(&dos.ldt[..], seg).wrapping_add(off)
    }
}

/// INT 31h is the kernel's unified syscall trap. Every kernel-owned exit
/// trampoline ends in `CD 31`, and PM clients also raise `INT 31h` directly
/// to call the DPMI services API. Mode + CS is the discriminator:
///
/// | Mode | Trap / CS:IP                        | Routes to                               | Slot space                       |
/// |------|-------------------------------------|-----------------------------------------|----------------------------------|
/// | VM86 | `0xCC` at `ROM_SEG:FE70..FF6F`     | `dos::rm_vector_dispatch`               | Vector table: `0..255`           |
/// | VM86 | `0xCC` at `ROM_SEG:FF70..FFAF`     | `dos::rm_ctrl_dispatch`                 | Control/callback table: `0..63`  |
/// | VM86 | `INT 31h`                           | `dos::rm_native_syscall`                | Synth INT 31h (COMMAND.COM)      |
/// | PM   | `0xCC` at `ROM_SEL:FE70..FF6F` | `mode_transitions::vector_stub_reflect` | Per-vector default reflection    |
/// | PM   | `0xCC` at `ROM_SEL:FF70..FFAF` | `dpmi::pm_stub_dispatch`                | PM host-stub return trampolines  |
/// | PM   | `INT 31h`                           | `dpmi::dpmi_api`                        | DPMI services (by AX)            |
///
/// Lives at the personality root because INT 31h spans both submodules
/// (RM-side stubs in `dos.rs`, PM-side stubs + DPMI API in `dpmi`).
#[derive(Clone, Copy)]
enum RomTrap {
    Vec(u8),
    Ctrl(dos::ControlSlot),
}

fn rom_trap_kind(mode: crate::UserMode, cs: u16, ip: u32) -> Option<RomTrap> {
    let rom_cs = if mode == crate::UserMode::VM86 {
        dos::ROM_SEG
    } else {
        dos_abi::ROM_SEL
    };
    if cs != rom_cs {
        return None;
    }
    let vec_start = dos::ROM_VEC_OFF as u32 + 1;
    let vec_end = vec_start + dos::ROM_VEC_COUNT as u32;
    let ctrl_start = dos::ROM_CTRL_OFF as u32 + 1;
    let ctrl_end = ctrl_start + dos::ROM_CTRL_COUNT as u32;
    if (vec_start..vec_end).contains(&ip) {
        Some(RomTrap::Vec((ip - vec_start) as u8))
    } else if (ctrl_start..ctrl_end).contains(&ip) {
        dos::ControlSlot::from_id((ip - ctrl_start) as u8).map(RomTrap::Ctrl)
    } else {
        None
    }
}

fn interrupt_vector(mode: crate::UserMode, cs: u16, regs: &Regs, trap_vector: u8) -> Option<u32> {
    if trap_vector == 0x31 {
        return Some(0x31);
    }
    let ip = if mode == crate::UserMode::VM86 {
        machine::vm86_ip(regs) as u32
    } else {
        regs.ip32()
    };
    if mode != crate::UserMode::VM86 && cs == dos_abi::USER_INT_SEL {
        if ip != 0x0801 && ip != 0x0805 {
            return Some(0x31);
        }
    }
    match rom_trap_kind(mode, cs, ip) {
        Some(RomTrap::Vec(v)) => Some(u32::from(v)),
        Some(RomTrap::Ctrl(slot)) => match slot {
            dos::ControlSlot::PmdosInt10 => Some(0x10),
            _ => None, // internal control/return trampoline
        },
        None => Some(u32::from(trap_vector)),
    }
}

pub(in crate::kernel) fn profile_interrupt_key(regs: &Regs, vector: u8) -> u32 {
    let vector = if vector == 3 || vector == 0x31 {
        let mode = regs.mode();
        let cs = if mode == crate::UserMode::VM86 { machine::vm86_cs(regs) } else { regs.code_seg() };
        let Some(vector) = interrupt_vector(mode, cs, regs, vector) else {
            return 0x8000_0000 | regs.ip32();
        };
        vector
    } else { u32::from(vector) };
    // File-read cost varies enormously with the DOS request size. Preserve CX
    // in the profile key so one aggregate AH=3F counter does not hide whether
    // a loader is issuing tiny records or useful streaming reads.
    if vector == 0x21 {
        let function = (regs.rax as u32 >> 8) & 0xFF;
        if function == 0x3F {
            return (vector << 24) | (function << 16) | (regs.rcx as u32 & 0xFFFF);
        }
    }
    (vector << 16) | if vector == 0x31 || vector == 0x33 {
        regs.rax as u32 & 0xFFFF
    } else {
        (regs.rax as u32 >> 8) & 0xFF
    }
}

#[inline(never)]
fn trace_interrupt(mode: crate::UserMode, cs: u16, regs: &Regs, trap_vector: u8) {
    if !should_trace() { return; }
    let Some(vector) = interrupt_vector(mode, cs, regs, trap_vector) else { return; };
    let ip = if mode == crate::UserMode::VM86 { machine::vm86_ip(regs) as u32 } else { regs.ip32() };
    crate::compact_dbg_println!(
        "[INT {:02X}] AX={:04x} BX={:04x} CX={:04x} DX={:04x} SI={:04x} DI={:04x} DS={:04x} ES={:04x} CS:IP={:04x}:{:08x}",
        vector, regs.rax as u16, regs.rbx as u16, regs.rcx as u16,
        regs.rdx as u16, regs.rsi as u16, regs.rdi as u16,
        regs.ds as u16, regs.es as u16, cs, ip,
    );
}

fn dispatch_rom_trap<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    trap: RomTrap,
) -> thread::KernelAction {
    use crate::UserMode;
    let mode = regs.mode();
    let cs = if mode == UserMode::VM86 { machine::vm86_cs(regs) } else { regs.code_seg() };
    trace_interrupt(mode, cs, regs, 3);
    match (mode, trap) {
        (UserMode::VM86, RomTrap::Vec(_))     => dos::rm_vector_dispatch(machine, bios_display, kt, dos, regs),
        (UserMode::VM86, RomTrap::Ctrl(slot)) => dos::rm_ctrl_dispatch(machine, kt, dos, regs, slot),
        (_, RomTrap::Vec(_))                  => { enter_user_irq(machine, regs, 5, 0); thread::KernelAction::Done }
        (_, RomTrap::Ctrl(slot))              => dpmi::pm_stub_dispatch(machine, bios_display, kt, dos, regs, slot),
    }
}

pub fn syscall<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    use crate::UserMode;
    let mode = regs.mode();
    let cs = if mode == UserMode::VM86 { machine::vm86_cs(regs) } else { regs.code_seg() };
    trace_interrupt(mode, cs, regs, 0x31);
    if mode == UserMode::VM86 {
        dos::rm_native_syscall(machine, kt, dos, regs)
    } else {
        dpmi::dpmi_api(machine, dos, regs)
    }
}

fn abort_burst<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> bool {
    if regs.mode() != crate::UserMode::VM86
        && regs.code_seg() == arch_abi::USER_CS
        && let Some(saved) = dos.burst_saved_regs.take()
    {
        if dos.dpmi_active
            && saved.mode() == crate::UserMode::Mode32
            && saved.flags32() & eflags::VIF_FLAG == 0
        {
            set_tf_source(dos, TF_LEARNING, true);
        }
        *regs = saved;
        prepare_user_tf(machine, dos, regs);
        return true;
    }
    false
}

/// Page-fault hook for the planar VGA trap: when a guest unchained-graphics
/// access to the VGA window faults, finish operations declined by the resident
/// handler (for example, a string destination requiring COW). TCG and Voodoo
/// use the same decoder here for every intercepted memory access.
/// Returns true if handled (resume), false → real SEGV.
pub fn try_vga_fault<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs, addr: u32) -> bool {
    if abort_burst(machine, dos, regs) {
        return true;
    }
    // The Voodoo's aperture is trapped the same way, through the same decoder
    // — a different window and a different device behind it, nothing else.
    if let Some(off) = dos.pc.voodoo.as_ref()
        .and_then(|voodoo| voodoo.aperture_offset(addr))
    {
        let _sample = super::voodoo_profile::Sample::start(super::voodoo_profile::Stage::Mmio);
        let (segments, def32) = fault_segment_bases(dos, regs);
        let voodoo = dos.pc.voodoo.as_mut().unwrap();
        return machine::mmio::voodoo_fault(machine, regs, voodoo, &segments, def32, off);
    }
    let (segments, def32) = fault_segment_bases(dos, regs);
    let cs = regs.code_seg();
    let limit = if regs.mode() == crate::UserMode::VM86 { 65535 }
        else if cs & 4 != 0 { dpmi::seg_limit(&dos.ldt[..], cs) }
        else { u32::MAX };
    let Some(dev) = dos.pc.vga.emulated() else { return false };
    machine::mmio::planar_fault(machine, regs, dev, &segments, limit, def32, addr)
}

fn trapped_planar_aperture<A: crate::Core>(dos: &thread::DosState<A>) -> (u32, u32) {
    let Some(dev) = dos.pc.vga.emulated() else { return (0, 0); };
    let state = &dev.state;
    match state.cpu_aperture() {
        ::vga::CpuAperture::Trapped { range } => (
            u32::from(range.start_page) * 4096,
            u32::from(range.end_page) * 4096,
        ),
        _ => (0, 0),
    }
}

fn is_burst_trigger_port(port: u16, gus_base: u16, mpu_base: u16) -> bool {
    if matches!(port, 0x3C8 | 0x3C9) {
        return true;
    }
    if mpu_base != 0 && port == mpu_base {
        return true;
    }
    if gus_base != 0 {
        let off = port.wrapping_sub(gus_base);
        if matches!(off, 0x104 | 0x105 | 0x107) {
            return true;
        }
    }
    false
}

fn is_burst_commit_port(port: u16, gus_base: u16, mpu_base: u16) -> bool {
    if matches!(port, 0x3C8 | 0x3C9) {
        return true;
    }
    if mpu_base != 0 && port == mpu_base {
        return true;
    }
    if gus_base != 0 {
        let off = port.wrapping_sub(gus_base);
        if matches!(off, 0x103 | 0x104 | 0x105 | 0x107) {
            return true;
        }
    }
    false
}

/// Hand off a bounded VGA/GUS port-output or planar-VGA write burst to the
/// Ring-3 interpreter in `DOS.DLL`. Safe: `VIF` is cleared during the burst,
/// pre-burst `Regs` are saved in `dos.burst_saved_regs`, and any unexpected
/// fault aborts cleanly back to the pre-burst guest state.
fn try_enter_burst<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    mode: u32,
) {
    if dos.burst_saved_regs.is_some()
        || regs.mode() == crate::UserMode::Mode64
        || dos.tf_sources != 0
        || dos.pc.sb_probe_delay.is_some()
        || regs.flags32() & eflags::TF_FLAG != 0
        || regs.flags32() & (eflags::VIF_FLAG | eflags::VIP_FLAG)
            == (eflags::VIF_FLAG | eflags::VIP_FLAG)
    {
        return;
    }
    if regs.mode() != crate::UserMode::VM86
        && matches!(regs.code_seg(), arch_abi::USER_CS | dos_abi::USER_INT_SEL)
    {
        return;
    }
    let (ap_start, ap_end) = trapped_planar_aperture(dos);
    let (gus_base, mpu_base) = {
        let audio = dos.pc.audio.lock();
        (audio.gus.base, audio.mpu.burst_base())
    };
    let dll_sp = machine.read::<u32>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, sp)));
    if dll_sp < dos::dos_dll_header().main_stack_bottom + 4096 {
        return;
    }
    dos.burst_saved_regs = Some(*regs);
    let ctx = dos_abi::BurstCtx {
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
        esp: regs.sp32(),
        eip: regs.ip32(),
        eflags: regs.flags32(),
        cs: regs.code_seg(),
        ss: regs.stack_seg(),
        ds: regs.ds as u16,
        es: regs.es as u16,
        fs: regs.fs as u16,
        gs: regs.gs as u16,
        mode,
        gus_base,
        mpu_base,
        aperture_start: ap_start,
        aperture_end: ap_end,
        count: 0,
    };
    let ctx_bytes = unsafe {
        core::slice::from_raw_parts(
            (&ctx as *const dos_abi::BurstCtx).cast::<u8>(),
            core::mem::size_of::<dos_abi::BurstCtx>(),
        )
    };
    machine.copy_to(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, burst_ctx)), ctx_bytes);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rip = u64::from(dos_abi::DOS_DLL_BASE + dos_abi::DLL_BURST_ENTRY_OFF);
    regs.frame.ss = u64::from(arch_abi::USER_DS);
    regs.frame.rsp = u64::from(dll_sp);
    regs.ds = u64::from(arch_abi::USER_DS);
    regs.es = u64::from(arch_abi::USER_DS);
    regs.fs = u64::from(arch_abi::USER_DS);
    regs.gs = u64::from(arch_abi::USER_DS);
    regs.frame.rflags = u64::from(eflags::IF_FLAG | 0x2);
}

/// Hand off a PM `CLI` / `STI` / post-unsupported-step VIF learning event to
/// the Ring-3 interpreter in `DOS.DLL` (`dos_burst_run`).
fn try_enter_vif<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    mode: u32,
    arg0: u32,
    arg1: u32,
) -> bool {
    if dos.burst_saved_regs.is_some()
        || regs.mode() != crate::UserMode::Mode32
        || matches!(regs.code_seg(), arch_abi::USER_CS | dos_abi::USER_INT_SEL)
    {
        return false;
    }
    let dll_sp = machine.read::<u32>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, sp)));
    if dll_sp < dos::dos_dll_header().main_stack_bottom + 4096 {
        return false;
    }
    dos.burst_saved_regs = Some(*regs);
    let ctx = dos_abi::BurstCtx {
        eax: regs.rax as u32,
        ebx: regs.rbx as u32,
        ecx: regs.rcx as u32,
        edx: regs.rdx as u32,
        esi: regs.rsi as u32,
        edi: regs.rdi as u32,
        ebp: regs.rbp as u32,
        esp: regs.sp32(),
        eip: regs.ip32(),
        eflags: regs.flags32(),
        cs: regs.code_seg(),
        ss: regs.stack_seg(),
        ds: regs.ds as u16,
        es: regs.es as u16,
        fs: regs.fs as u16,
        gs: regs.gs as u16,
        mode,
        gus_base: 0,
        mpu_base: 0,
        aperture_start: arg0,
        aperture_end: arg1,
        count: 0,
    };
    let ctx_bytes = unsafe {
        core::slice::from_raw_parts(
            (&ctx as *const dos_abi::BurstCtx).cast::<u8>(),
            core::mem::size_of::<dos_abi::BurstCtx>(),
        )
    };
    machine.copy_to(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, burst_ctx)), ctx_bytes);
    regs.frame.cs = u64::from(arch_abi::USER_CS);
    regs.frame.rip = u64::from(dos_abi::DOS_DLL_BASE + dos_abi::DLL_BURST_ENTRY_OFF);
    regs.frame.ss = u64::from(arch_abi::USER_DS);
    regs.frame.rsp = u64::from(dll_sp);
    regs.ds = u64::from(arch_abi::USER_DS);
    regs.es = u64::from(arch_abi::USER_DS);
    regs.fs = u64::from(arch_abi::USER_DS);
    regs.gs = u64::from(arch_abi::USER_DS);
    regs.frame.rflags = u64::from(eflags::IF_FLAG | 0x2);
    true
}

fn commit_burst<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    let Some(mut saved) = dos.burst_saved_regs.take() else {
        return thread::KernelAction::Done;
    };
    let mut ctx = dos_abi::BurstCtx {
        eax: 0, ebx: 0, ecx: 0, edx: 0, esi: 0, edi: 0, ebp: 0, esp: 0,
        eip: 0, eflags: 0, cs: 0, ss: 0, ds: 0, es: 0, fs: 0, gs: 0,
        mode: 0, gus_base: 0, mpu_base: 0, aperture_start: 0, aperture_end: 0, count: 0,
    };
    let ctx_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut ctx as *mut dos_abi::BurstCtx).cast::<u8>(),
            core::mem::size_of::<dos_abi::BurstCtx>(),
        )
    };
    machine.copy_from(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, burst_ctx)), ctx_bytes);
    let is_vif = matches!(
        ctx.mode,
        dos_abi::BURST_MODE_VIF_CLI | dos_abi::BURST_MODE_VIF_STI | dos_abi::BURST_MODE_VIF_STEP
    );
    if !is_vif {
        let count = (ctx.count as usize).min(dos_abi::DLL_BURST_MAX_OPS);
        if count > 0 {
            let mut chunk = [dos_abi::BurstOp { target: 0, value: 0, _pad: 0 }; 256];
            let mut done = 0usize;
            if ctx.mode == dos_abi::BURST_MODE_IO {
                let (gus_base, mpu_base) = {
                    let audio = dos.pc.audio.lock();
                    (audio.gus.base, audio.mpu.burst_base())
                };
                while done < count {
                    let n = (count - done).min(chunk.len());
                    let byte_len = n * core::mem::size_of::<dos_abi::BurstOp>();
                    let src = dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, burst_buf))
                        + (done * core::mem::size_of::<dos_abi::BurstOp>()) as u64;
                    let dst_bytes = unsafe {
                        core::slice::from_raw_parts_mut(chunk.as_mut_ptr().cast::<u8>(), byte_len)
                    };
                    machine.copy_from(src, dst_bytes);
                    for op in &chunk[..n] {
                        if is_burst_commit_port(op.target, gus_base, mpu_base) {
                            machine::emulate_outb(
                                machine, &mut dos.pc, &mut saved, op.target, op.value,
                            );
                        }
                    }
                    done += n;
                }
            }
        }
    }
    saved.rax = (saved.rax & !0xFFFF_FFFF) | u64::from(ctx.eax);
    saved.rbx = (saved.rbx & !0xFFFF_FFFF) | u64::from(ctx.ebx);
    saved.rcx = (saved.rcx & !0xFFFF_FFFF) | u64::from(ctx.ecx);
    saved.rdx = (saved.rdx & !0xFFFF_FFFF) | u64::from(ctx.edx);
    saved.rsi = (saved.rsi & !0xFFFF_FFFF) | u64::from(ctx.esi);
    saved.rdi = (saved.rdi & !0xFFFF_FFFF) | u64::from(ctx.edi);
    saved.rbp = (saved.rbp & !0xFFFF_FFFF) | u64::from(ctx.ebp);
    saved.set_sp32(ctx.esp);
    saved.set_ip32(ctx.eip);
    const USER_STATUS_FLAGS: u32 = eflags::CF_FLAG
        | eflags::PF_FLAG
        | eflags::AF_FLAG
        | eflags::ZF_FLAG
        | eflags::SF_FLAG
        | eflags::DF_FLAG
        | eflags::OF_FLAG;
    if is_vif {
        saved.frame.cs = u64::from(ctx.cs);
        saved.frame.ss = u64::from(ctx.ss);
        saved.ds = u64::from(ctx.ds);
        saved.es = u64::from(ctx.es);
        saved.fs = u64::from(ctx.fs);
        saved.gs = u64::from(ctx.gs);
        const VIF_COMMIT_FLAGS: u32 = USER_STATUS_FLAGS | eflags::VIF_FLAG | eflags::NT_FLAG;
        let new_flags = (saved.flags32() & !(VIF_COMMIT_FLAGS | eflags::RF_FLAG))
            | (ctx.eflags & VIF_COMMIT_FLAGS);
        saved.set_flags32(new_flags);
        let still_learning = ctx.count != 0;
        set_tf_source(dos, TF_LEARNING, still_learning);
        if still_learning {
            dos.vif_stats[3] = dos.vif_stats[3].wrapping_add(1);
        }
    } else {
        let new_flags = (saved.flags32() & !(USER_STATUS_FLAGS | eflags::RF_FLAG))
            | (ctx.eflags & USER_STATUS_FLAGS);
        saved.set_flags32(new_flags);
    }
    *regs = saved;
    prepare_user_tf(machine, dos, regs);
    thread::KernelAction::Done
}

/// Resolve all instruction operands from DOS's descriptors. Only GDT
/// selectors need arch's table; LDT descriptors are already owned by DOS.
fn fault_segment_bases<A: crate::Core>(
    dos: &thread::DosState<A>,
    regs: &Regs,
) -> ([u32; 6], bool) {
    let vm86 = regs.mode() == crate::UserMode::VM86;
    let cs = regs.code_seg();
    let segments = [regs.es as u16, cs, regs.stack_seg(), regs.ds as u16,
        regs.fs as u16, regs.gs as u16].map(|sel| {
        if vm86 { u32::from(sel) << 4 }
        else if sel == 0 { 0 }
        else if sel & 4 != 0 { dpmi::seg_base(&dos.ldt[..], sel) }
        else { A::seg_base(sel) }
    });
    let def32 = !vm86 && if cs & 4 != 0 {
        dpmi::seg_is_32(&dos.ldt[..], cs)
    } else { A::seg_is_32(cs) };
    (segments, def32)
}

fn set_tf_source<A: crate::Core>(dos: &mut thread::DosState<A>, source: u8, on: bool) {
    if on { dos.tf_sources |= source; } else { dos.tf_sources &= !source; }
}

#[inline]
fn is_vif_carrier_trap(regs: &Regs) -> bool {
    regs.flags32() & eflags::NT_FLAG != 0
}

/// Complete a tagged VIF carrier window (`TF | NT` loaded by a learned
/// `POPF`/`IRET`): clear `NT` + `user_tf`, restore `VIF = 1`, and clear
/// `TF_LEARNING`. Shared by ordinary `#DB` and the `#TS(0)` fallback for an
/// `IRET` encountered during `TF`'s one-instruction delay.
fn finish_vif_carrier<A: crate::Core>(dos: &mut thread::DosState<A>, regs: &mut Regs) {
    regs.clear_flag32(eflags::NT_FLAG);
    regs.set_user_tf(false);
    regs.set_flags32(regs.flags32() | eflags::VIF_FLAG);
    set_tf_source(dos, TF_LEARNING, false);
    regs.project_tf();
    dos.vif_stats[2] = dos.vif_stats[2].wrapping_add(1);
}

pub(super) fn on_vif_sti<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) {
    if dos.dpmi_active && (dos.tf_sources & TF_LEARNING) != 0 {
        if !try_enter_vif(machine, dos, regs, dos_abi::BURST_MODE_VIF_STI, 0, 0) {
            set_tf_source(dos, TF_LEARNING, false);
        }
    }
    regs.project_tf();
}

pub(crate) fn prepare_user_tf<A: crate::Core>(
    machine: &mut A,
    dos: &thread::DosState<A>,
    regs: &mut Regs,
) {
    let forced = effective_tf_sources(dos, regs) != 0;
    regs.set_forced_tf(forced);
    regs.project_tf();
    if dos.dpmi_active {
        let strip = u8::from(forced && !regs.user_tf());
        if machine.read::<u8>(0x0D01) != strip {
            machine.write::<u8>(0x0D01, strip);
        }
    }
}

fn effective_tf_sources<A: crate::Core>(dos: &thread::DosState<A>, regs: &Regs) -> u8 {
    let vm86 = regs.mode() == crate::UserMode::VM86;
    if !vm86 && matches!(regs.code_seg(), arch_abi::USER_CS | dos_abi::USER_INT_SEL) {
        return 0;
    }
    if vm86 && !(dos.dpmi_active && is_vif_carrier_trap(regs)) {
        dos.tf_sources & !TF_LEARNING
    } else {
        dos.tf_sources
    }
}

fn active_tf_sources<A: crate::Core>(dos: &thread::DosState<A>, regs: &Regs) -> u8 {
    effective_tf_sources(dos, regs) | if regs.user_tf() { TF_USER } else { 0 }
}

/// Split the physical TF observed on entry back into guest and kernel state.
/// The forced-TF shadow records whether the last user entry projected an
/// internal source, so that projection can never be mistaken for guest TF.
fn enter_kernel_tf<A: crate::Core>(
    dos: &mut thread::DosState<A>, regs: &mut Regs, event: &crate::KernelEvent,
) {
    // KVM implements single-step through KVM_GUESTDBG and consequently strips
    // TF from the returned RFLAGS. A debug event itself is authoritative that
    // the projected TF was active for the retired instruction.
    let actual = regs.flags32() & eflags::TF_FLAG != 0
        || matches!(event, crate::KernelEvent::DebugTrap | crate::KernelEvent::Exception(1));
    let vif = dos.dpmi_active
        && (is_vif_carrier_trap(regs)
            || (regs.mode() != crate::UserMode::VM86 && (dos.tf_sources & TF_LEARNING) != 0));
    if actual && vif {
        dos.tf_sources |= TF_LEARNING;
    }
    if !regs.forced_tf() && !(actual && vif) {
        regs.set_user_tf(actual);
    }
    regs.set_forced_tf(false);
    regs.project_tf();
}

/// Dispatch the #DB produced by one retired instruction to every TF source
/// that was active for that instruction.
fn handle_debug_trap<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    sources: u8,
) -> thread::KernelAction {
    if sources & TF_DELAY != 0
        && dos.pc.audio.lock().sb.complete_probe_step().is_some_and(|done| done)
    {
        set_tf_source(dos, TF_DELAY, false);
    }

    if sources & TF_LEARNING != 0 {
        if is_vif_carrier_trap(regs) {
            finish_vif_carrier(dos, regs);
        } else if regs.mode() != crate::UserMode::VM86
            && matches!(regs.code_seg(), arch_abi::USER_CS | dos_abi::USER_INT_SEL)
        {
            // #DB fired on entry to a Ring-3 IDT trap gate (`INT 31h`, etc.)
            // while `TF_LEARNING` was active. Keep `TF_LEARNING` armed so the
            // `IRETD` back to the guest (which pops the saved `TF=1`) resumes
            // VIF learning instead of being misclassified as a guest `#DB`.
            return thread::KernelAction::Done;
        } else if regs.mode() != crate::UserMode::VM86
            && dos.dpmi_active
            && try_enter_vif(machine, dos, regs, dos_abi::BURST_MODE_VIF_STEP, 0, 0)
        {
            return thread::KernelAction::Done;
        } else {
            set_tf_source(dos, TF_LEARNING, false);
        }
    }

    let mut action = thread::KernelAction::Done;
    if sources & TF_USER != 0 {
        // Exception dispatch sees only the guest's TF. Kernel-owned stepping
        // remains in dos.tf_sources and cannot leak into the exception frame.
        action = if regs.mode() == crate::UserMode::VM86 {
            if machine.read::<u16>(4 + 2) != dos::ROM_SEG {
                machine.reflect_vm86_int(regs, 1);
            } else {
                regs.set_user_tf(false);
                regs.project_tf();
            }
            thread::KernelAction::Done
        } else if dos.dpmi_active {
            dpmi::dispatch_dpmi_exception(machine, dos, regs, 1)
        } else {
            regs.set_user_tf(false);
            regs.project_tf();
            thread::KernelAction::Done
        };
    }
    regs.project_tf();
    action
}

/// Single entry point the event loop calls for the DOS personality.
/// All DOS/DPMI-specific knowledge (VM86 INT routing, DPMI INT 31, soft INT
/// reflection, In/Out/Ins/Outs port virtualization, exception → DPMI exception
/// handler, GP-fault classification) lives here, not in `startup.rs`.
///
/// `PageFault` is excluded — the loop handles it inline because it needs
/// access to the full `Thread` (for `signal_thread`).
pub fn handle_event<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    kevent: crate::KernelEvent,
) -> thread::KernelAction {
    enter_kernel_tf(dos, regs, &kevent);
    let was_in_burst = dos.burst_saved_regs.is_some();
    let sources = active_tf_sources(dos, regs);
    let emulated = matches!(
        kevent,
        crate::KernelEvent::VifWindow { .. }
            | crate::KernelEvent::Hlt
            | crate::KernelEvent::SoftInt(_)
            | crate::KernelEvent::In { .. }
            | crate::KernelEvent::Out { .. }
            | crate::KernelEvent::Ins { .. }
            | crate::KernelEvent::Outs { .. }
    );
    let action = handle_event_inner(machine, bios_display, kt, dos, regs, kevent);
    if was_in_burst || dos.burst_saved_regs.is_some() {
        return action;
    }
    // A completed RM call may restore a learning caller. Resume Ring-3 VIF
    // learning now, before a native POPF/IRET can retire without repair.
    let sources = sources | if regs.mode() != crate::UserMode::VM86
        && (dos.tf_sources & TF_LEARNING) != 0
    {
        TF_LEARNING
    } else {
        0
    };
    let sources = (sources & effective_tf_sources(dos, regs))
        | if regs.user_tf() { sources & TF_USER } else { 0 };
    if emulated && sources != 0 {
        let debug = handle_debug_trap(machine, dos, regs, sources);
        if matches!(debug, thread::KernelAction::Done) { action } else { debug }
    } else {
        action
    }
}

fn handle_event_inner<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    kevent: crate::KernelEvent,
) -> thread::KernelAction {
    use crate::KernelEvent as KE;

    let is_vm86 = regs.mode() == crate::UserMode::VM86;
    match kevent {
        KE::Irq => thread::KernelAction::Done,
        // Virtual IF: arch reflected a PM CLI/STI (window toggle); Ring-3
        // `DOS.DLL` (`vif.rs`) owns the per-space site table and bounded
        // interpreter learning loop.
        KE::VifWindow { entry_ip, vif_was_on } => {
            let viopl = (regs.flags32() & eflags::IOPL_MASK) >> eflags::IOPL_SHIFT;
            let in_hw_irq = IN_HW_IRQ_CONTEXT.load(core::sync::atomic::Ordering::Relaxed);
            if viopl >= 2 && !in_hw_irq && dos.dpmi_active {
                let vif_now = regs.flags32() & eflags::VIF_FLAG != 0;
                if vif_was_on && !vif_now {
                    dos.vif_stats[0] = dos.vif_stats[0].wrapping_add(1);
                    try_enter_vif(
                        machine,
                        dos,
                        regs,
                        dos_abi::BURST_MODE_VIF_CLI,
                        entry_ip,
                        u32::from(viopl == 3),
                    );
                } else if !vif_was_on && vif_now {
                    on_vif_sti(machine, dos, regs);
                }
            }
            thread::KernelAction::Done
        }
        KE::DebugTrap => {
            let sources = active_tf_sources(dos, regs);
            handle_debug_trap(machine, dos, regs, sources)
        }
        KE::EmulatedStep { user_was } => {
            let sources = effective_tf_sources(dos, regs) | if user_was { TF_USER } else { 0 };
            handle_debug_trap(machine, dos, regs, sources)
        }
        // Cooperative focus: HLT means "park me until an IRQ arrives". It
        // must NOT yield/schedule — that would hand focus to the next Ready
        // thread on the very first idle cycle, defeating task switching. The Phase 1
        // drain re-runs raise_pending each iteration, so any pending IRQ
        // gets injected on the next round.
        KE::Hlt => thread::KernelAction::Done,
        KE::SoftInt(n) => {
            if n == 3 {
                let cs = if is_vm86 { machine::vm86_cs(regs) } else { regs.code_seg() };
                let ip = if is_vm86 { machine::vm86_ip(regs) as u32 } else { regs.ip32() };
                if !is_vm86 && cs == arch_abi::USER_CS {
                    // SYS_MODIFY_LDT mutates dos.ldt/ldt_alloc; SYS_WRITE uses dos for putchar.
                    if regs.rax as u32 == crate::kernel::os_syscall::SYS_SIGRETURN {
                        if regs.rbx as u32 == 1 {
                            return commit_burst(machine, dos, regs);
                        }
                        if regs.rbx as u32 == 4 {
                            let hw_irq_mode = regs.rcx as u32;
                            let dl = (regs.rdx as u32 as u64) | ((regs.rsi as u32 as u64) << 32);
                            let status = regs.rdi as u32;
                            dos.pc.next_timer_ns = dl;
                            dos.pc.irq_pending = (status >> 16) != 0;
                            dos.pc.irq_lines.sync_irr(status as u16);
                            dos.pc.event_deferred = false;
                            if hw_irq_mode == 0 {
                                IN_HW_IRQ_CONTEXT.store(false, core::sync::atomic::Ordering::Relaxed);
                            } else if hw_irq_mode == 1 {
                                IN_HW_IRQ_CONTEXT.store(true, core::sync::atomic::Ordering::Relaxed);
                            }
                            let mut saved = Regs::empty();
                            let bytes = unsafe {
                                core::slice::from_raw_parts_mut(
                                    (&mut saved as *mut Regs).cast::<u8>(),
                                    core::mem::size_of::<Regs>(),
                                )
                            };
                            machine.copy_from(u64::from(dos::dos_dll_header().irq_ctx), bytes);
                            *regs = saved;
                            return thread::KernelAction::Done;
                        }
                        if regs.rbx as u32 == 5 {
                            let kind_arg = regs.rcx as u32;
                            let kind = kind_arg >> 24;
                            let arg = kind_arg & 0x00FF_FFFF;
                            if kind != 4 {
                                let dl = (regs.rdx as u32 as u64) | ((regs.rsi as u32 as u64) << 32);
                                let status = regs.rdi as u32;
                                dos.pc.next_timer_ns = dl;
                                dos.pc.irq_pending = (status >> 16) != 0;
                                dos.pc.irq_lines.sync_irr(status as u16);
                                match kind {
                                    0 => {} // SyncIrq
                                    1 => dos.pc.audio.lock().spk.set_divisor(arg as u16),
                                    2 => dos.pc.audio.lock().spk.set_port61(arg as u8),
                                    3 => {
                                        dos.pc.audio.lock().sb.acknowledge_irq(machine, arg as u8);
                                        dos.pc.irq_pending = true;
                                    }
                                    _ => {}
                                }
                            } else {
                                dos.pc.event_deferred = false;
                            }
                            let mut saved = Regs::empty();
                            let bytes = unsafe {
                                core::slice::from_raw_parts_mut(
                                    (&mut saved as *mut Regs).cast::<u8>(),
                                    core::mem::size_of::<Regs>(),
                                )
                            };
                            machine.copy_from(u64::from(dos::dos_dll_header().user_pf_ctx), bytes);
                            *regs = saved;
                            return thread::KernelAction::Done;
                        }
                        if regs.rbx as u32 == 6 {
                            let mut saved = Regs::empty();
                            let bytes = unsafe {
                                core::slice::from_raw_parts_mut(
                                    (&mut saved as *mut Regs).cast::<u8>(),
                                    core::mem::size_of::<Regs>(),
                                )
                            };
                            machine.copy_from(u64::from(dos::dos_dll_header().user_pf_ctx), bytes);
                            let iopl = regs.frame.rflags & u64::from(eflags::IOPL_MASK);
                            let vm = saved.frame.rflags & u64::from(eflags::VM_FLAG) != 0;
                            if !vm {
                                saved.frame.cs |= 3;
                                saved.frame.ss |= 3;
                            }
                            saved.frame.rflags = (saved.frame.rflags & !u64::from(eflags::TF_FLAG | eflags::IOPL_MASK))
                                | u64::from(eflags::IF_FLAG | 0x2)
                                | iopl;
                            *regs = saved;
                            return thread::KernelAction::Done;
                        }
                        if regs.rbx as u32 == 2 {
                            let mut saved = Regs::empty();
                            let bytes = unsafe {
                                core::slice::from_raw_parts_mut(
                                    (&mut saved as *mut Regs).cast::<u8>(),
                                    core::mem::size_of::<Regs>(),
                                )
                            };
                            machine.copy_from(u64::from(dos::dos_dll_header().user_pf_ctx), bytes);
                            *regs = saved;
                            if saved.cr2 >= 0xFFFE_0000 {
                                let port = (saved.cr2 & 0xFFFF) as u16;
                                let size = match saved.err_code & 0xFF {
                                    1 => 1u32,
                                    2 => 2u32,
                                    _ => 4u32,
                                };
                                if saved.cr2 >= 0xFFFF_0000 {
                                    machine::handle_out_event(machine, &mut dos.pc, regs, port, size);
                                    if let Some(delay) = dos.pc.sb_probe_delay.take() {
                                        set_tf_source(dos, TF_DELAY, delay);
                                    }
                                    regs.project_tf();
                                    let (gus_base, mpu_base) = {
                                        let audio = dos.pc.audio.lock();
                                        (audio.gus.base, audio.mpu.burst_base())
                                    };
                                    if is_burst_trigger_port(port, gus_base, mpu_base) {
                                        try_enter_burst(machine, dos, regs, dos_abi::BURST_MODE_IO);
                                    }
                                } else {
                                    machine::handle_in_event(machine, &mut dos.pc, regs, port, size);
                                    let mpu_base = dos.pc.audio.lock().mpu.burst_base();
                                    if size == 1 && mpu_base != 0 && port == mpu_base.wrapping_add(1) {
                                        try_enter_burst(machine, dos, regs, dos_abi::BURST_MODE_IO);
                                    }
                                }
                                return thread::KernelAction::Done;
                            }
                            if try_vga_fault(machine, dos, regs, saved.cr2 as u32) {
                                return thread::KernelAction::Done;
                            }
                            return handle_event_inner(
                                machine,
                                bios_display,
                                kt,
                                dos,
                                regs,
                                KE::Exception(14),
                            );
                        }
                        return dpmi::sigreturn(machine, dos, regs);
                    }
                    if regs.rax as u32 == crate::kernel::os_syscall::SYS_MODIFY_LDT {
                        if regs.rbx as u32 == 4 {
                            dpmi::activate_from_dll(machine, dos, regs);
                            return thread::KernelAction::Done;
                        }
                        if regs.rbx as u32 == 5 {
                            let scope = KernelExecScope {
                                files: thread::SavedFdTable::capture(kt),
                                ldt: core::mem::replace(&mut dos.ldt, fresh_ldt()),
                                ldt_alloc: core::mem::replace(
                                    &mut dos.ldt_alloc,
                                    [0u32; dpmi::LDT_ENTRIES / 32],
                                ),
                                dpmi_active: core::mem::replace(&mut dos.dpmi_active, false),
                                pm_dos: core::mem::replace(&mut dos.pm_dos, false),
                                cpu_pacer: core::mem::take(&mut dos.cpu_pacer),
                                cpu_limit_override: core::mem::replace(&mut dos.cpu_limit_override, 0),
                                window_hidden: core::mem::replace(&mut kt.window_hidden, false),
                            };
                            dos.exec_scopes.push(scope);
                            dos.tf_sources = 0;
                            dpmi::install_kernel_ldt_slots(machine, dos);
                            machine.load_ldt(&dos.ldt[..]);
                            dos::files::unmap_all_fast_files(machine, kt);
                            regs.rax = 0;
                            return thread::KernelAction::Done;
                        }
                        if regs.rbx as u32 == 6 {
                            let preserve_pm = (regs.rcx as u32) != 0;
                            let Some(scope) = dos.exec_scopes.pop() else {
                                regs.rax = (-22i32) as u32 as u64;
                                return thread::KernelAction::Done;
                            };
                            dos::files::unmap_all_fast_files(machine, kt);
                            if !preserve_pm {
                                scope.files.restore(kt);
                            }
                            let kept_child_pm = preserve_pm && dos.dpmi_active;
                            if !kept_child_pm {
                                dos.dpmi_active = scope.dpmi_active;
                                dos.ldt = scope.ldt;
                                dos.ldt_alloc = scope.ldt_alloc;
                                dos.pm_dos = scope.pm_dos;
                            }
                            dos.tf_sources = 0;
                            machine.load_ldt(&dos.ldt[..]);
                            dos.cpu_pacer = scope.cpu_pacer;
                            dos.cpu_limit_override = scope.cpu_limit_override;
                            kt.window_hidden = scope.window_hidden;
                            regs.rax = u64::from(kept_child_pm);
                            return thread::KernelAction::Done;
                        }
                        let view = crate::kernel::os_syscall::LdtView {
                            ldt: &mut dos.ldt[..],
                            alloc: &mut dos.ldt_alloc[..],
                        };
                        return crate::kernel::os_syscall::dispatch(
                            machine, kt, regs, Some(view), |_, _| {}, |_, _, _, _, _, _| false,
                        );
                    }
                    if regs.rax as u32 == dos_abi::SYS_DISPLAY {
                        machine::vga::display_call(machine, bios_display, dos, regs);
                        return thread::KernelAction::Done;
                    }
                    if regs.rax as u32 == crate::kernel::os_syscall::SYS_MMAP_PHYS {
                        return crate::kernel::os_syscall::dispatch(
                            machine,
                            kt,
                            regs,
                            None,
                            |_, _| {},
                            |m, phys, size, vbase, pages, linear| {
                                dos.pc.map_physical(m, phys, size, vbase, pages, linear)
                            },
                        );
                    }
                    return crate::kernel::os_syscall::dispatch(
                        machine,
                        kt,
                        regs,
                        None,
                        |m, bytes| {
                            for &b in bytes {
                                dos::dos_putchar(m, dos, b);
                            }
                        },
                        |_, _, _, _, _, _| false,
                    );
                }
                if !is_vm86 && cs == dos_abi::USER_INT_SEL {
                    if ip == 0x0801 {
                        // Non-0x31 vector fallback from `dpmi_vec_fallback` (`0x0800`):
                        // `[SS:SP]` holds 4-byte vector + caller's 12-byte 32-bit IRET frame.
                        let vec = crate::kernel::user_int::pop_dpmi_vec_fallback(machine, &dos.ldt[..], regs);
                        if vec == 0x10 {
                            return dos::pmdos_int10_handler(machine, bios_display, dos, regs);
                        }
                        enter_user_irq(machine, regs, 4, u32::from(vec));
                        return thread::KernelAction::Done;
                    }
                    if ip == 0x0805 {
                        // Chainable default handler fallback from `dpmi_chain_fallback` (`0x0804`):
                        // `[SS:SP]` holds 4-byte vector on top of a `client_use32`-sized IRET frame.
                        let vec = crate::kernel::user_int::pop_dpmi_chain_fallback(machine, &dos.ldt[..], regs);
                        if vec == 0x10 {
                            return dos::pmdos_int10_handler(machine, bios_display, dos, regs);
                        }
                        if vec == 0x21 && dos.pm_dos {
                            return dos::pmdos_int21_handler(machine, bios_display, kt, dos, regs);
                        }
                        enter_user_irq(machine, regs, 2, u32::from(vec));
                        return thread::KernelAction::Done;
                    }
                    // Fallback `0xCC` from Ring-3 Rust `dpmi_host` -> kernel `dpmi_api`.
                    return syscall(machine, kt, dos, regs);
                }
                if let Some(trap) = rom_trap_kind(regs.mode(), cs, ip) {
                    return dispatch_rom_trap(machine, bios_display, kt, dos, regs, trap);
                }
            }
            if n == 0x31 {
                if !is_vm86 && dos.dpmi_active {
                    enter_user_irq(machine, regs, 6, 0x31);
                    thread::KernelAction::Done
                } else {
                    // Synthetic COMMAND.COM INT 31h (VM86).
                    syscall(machine, kt, dos, regs)
                }
            } else {
                // Invariants: VM86 only ever traps INT 31h (only entry in
                // the TSS bitmap), and the only path into PM is DPMI. So a
                // PM clients deliver via DPMI's soft-INT path. VM86
                // software INTs go through the IDT-redirect bitmap to
                // RM IVT[n] without trapping; the only VM86 soft-INTs
                // that *do* land here are the DPL=3 IDT vectors (3 and
                // 4 — `int3` debugger, `into` overflow). DOS's default
                // IVT[3]/[4] entry is normally our bare `IRET`, and the CPU
                // already reports IP-after-the-instruction, so a no-op is
                // equivalent to executing that default handler. A guest may
                // hook either vector, though: Future Crew's ST3 packer uses
                // an INT 3 handler as part of its self-decryption. Reflect
                // hooked vectors with the already-advanced IP on the frame.
                if is_vm86 {
                    debug_assert!(matches!(n, 3 | 4),
                        "VM86 SoftInt({:#x}) bubbled to dos — only INT 3/4 should trap from VM86", n);
                    let ivt_seg = machine.read::<u16>(((n as usize) * 4 + 2) as u64);
                    if ivt_seg != dos::ROM_SEG {
                        machine.reflect_vm86_int(regs, n);
                    }
                    thread::KernelAction::Done
                } else {
                    debug_assert!(dos.dpmi_active,
                        "PM SoftInt({:#x}) without an active DPMI session", n);
                    enter_user_irq(machine, regs, 4, u32::from(n));
                    thread::KernelAction::Done
                }
            }
        }
        KE::In { port, size } => {
            machine::handle_in_event(machine, &mut dos.pc, regs, port, size.bytes());
            let mpu_base = dos.pc.audio.lock().mpu.burst_base();
            if size == arch_abi::IoSize::Byte && mpu_base != 0 && port == mpu_base.wrapping_add(1) {
                try_enter_burst(machine, dos, regs, dos_abi::BURST_MODE_IO);
            }
            thread::KernelAction::Done
        }
        KE::Out { port, size } => {
            machine::handle_out_event(machine, &mut dos.pc, regs, port, size.bytes());
            if let Some(delay) = dos.pc.sb_probe_delay.take() {
                set_tf_source(dos, TF_DELAY, delay);
            }
            regs.project_tf();
            let (gus_base, mpu_base) = {
                let audio = dos.pc.audio.lock();
                (audio.gus.base, audio.mpu.burst_base())
            };
            if is_burst_trigger_port(port, gus_base, mpu_base) {
                try_enter_burst(machine, dos, regs, dos_abi::BURST_MODE_IO);
            }
            thread::KernelAction::Done
        }
        KE::Ins { size, rep, addr32 } => {
            machine::handle_ins_event(machine, &mut dos.pc, regs, size.bytes(), rep, addr32);
            thread::KernelAction::Done
        }
        KE::Outs { size, rep, addr32 } => {
            let port = regs.rdx as u16;
            machine::handle_outs_event(machine, &mut dos.pc, regs, size.bytes(), rep, addr32);
            if let Some(delay) = dos.pc.sb_probe_delay.take() {
                set_tf_source(dos, TF_DELAY, delay);
            }
            regs.project_tf();
            let (gus_base, mpu_base) = {
                let audio = dos.pc.audio.lock();
                (audio.gus.base, audio.mpu.burst_base())
            };
            if is_burst_trigger_port(port, gus_base, mpu_base) {
                try_enter_burst(machine, dos, regs, dos_abi::BURST_MODE_IO);
            }
            thread::KernelAction::Done
        }
        KE::Exception(n) => {
            if abort_burst(machine, dos, regs) {
                return thread::KernelAction::Done;
            }
            // CLI/STI never arrive here: a CPL-3 CLI/STI #GP is a sensitive
            // instruction the ARCH emulates against the virtual IF below the
            // boundary (metal: the #GP monitor; interp: the exception path in
            // cpu.rs) — the kernel sees identical events from both backends.
            //
            // PM VIF learning is paused in VM86, where IF is already
            // virtualized by VME or the instruction monitor. A tagged flags
            // carrier still owns its completion trap. Bare VM86 programs may
            // also hook INT 1 and single-step themselves (ST3's packer).
            if n == 1 {
                let sources = active_tf_sources(dos, regs);
                return handle_debug_trap(machine, dos, regs, sources);
            }

            // NT is RetroOS's in-band provenance marker for a VIF TF carrier.
            // If TF's one-instruction delay encounters IRET, x86 consults the
            // zero TSS backlink first and raises #TS(0). Complete the carrier,
            // then emulate that same IRET with NT clear so its own IF image is
            // applied through the ordinary monitor path.
            if n == 10 && regs.err_code == 0
                && is_vif_carrier_trap(regs)
                && dos.dpmi_active
            {
                finish_vif_carrier(dos, regs);
                return match machine.monitor(regs) {
                    arch_abi::monitor::MonitorResult::Resume => thread::KernelAction::Done,
                    arch_abi::monitor::MonitorResult::Event(event) => {
                        handle_event(machine, bios_display, kt, dos, regs, event)
                    }
                };
            }

            // DPMI dispatch selects the PM exception handler or the RM
            // handler/IVT according to the mode where the fault occurred.
            if dos.dpmi_active {
                // A #GP reflected to a PM client is almost always a segment
                // limit the client thinks is wider than it is — the Glide
                // tests fault on an aperture read whose linear address lies
                // outside DS. The client's own handler prints registers but
                // reads the descriptors AFTER it has restored them, so dump
                // the live LDT view here, where it is still the fault's.
                if n == 13 {
                    log_pm_gp(machine, dos, regs);
                } else if n == 6 {
                    log_pm_ud(machine, dos, regs);
                }
                dpmi::dispatch_dpmi_exception(machine, dos, regs, n as u32)
            } else if is_vm86 && matches!(n, 0..=7 | 16 | 17 | 19)
                && machine.read::<u16>(((n as usize) * 4 + 2) as u64) != dos::ROM_SEG
            {
                // Bare VM86 (no DPMI): reflect the CPU exceptions that a
                // real-mode program can handle through the same-numbered IVT
                // vector. This includes #UD: DOS programs may deliberately
                // execute invalid encodings during CPU detection and
                // repair/advance the saved IP in their INT 6 handler. Only
                // guest-hooked vectors are reflected: returning
                // through the substitute BIOS's default IRET stub would retry
                // same fault forever. #GP and #PF remain monitor/paging events,
                // while protected-mode-only selector faults cannot originate
                // from ordinary VM86 instructions.
                machine.reflect_vm86_int(regs, n);
                thread::KernelAction::Done
            } else {
                let lin = if is_vm86 {
                    ((regs.code_seg() as u32) << 4).wrapping_add(regs.ip32())
                } else {
                    A::seg_base(regs.code_seg()).wrapping_add(regs.ip32())
                };
                let mut bytes = [0u8; 8];
                let _ = machine.high_copy(lin as u64, &mut bytes, false);
                let ss_lin = if is_vm86 {
                    ((regs.stack_seg() as u32) << 4).wrapping_add(regs.sp32() & 0xFFFF)
                } else {
                    A::seg_base(regs.stack_seg()).wrapping_add(regs.sp32())
                };
                let mut stk_bytes = [0u8; 12];
                let _ = machine.high_copy(ss_lin as u64, &mut stk_bytes, false);
                let s0 = u16::from_le_bytes([stk_bytes[0], stk_bytes[1]]);
                let s1 = u16::from_le_bytes([stk_bytes[2], stk_bytes[3]]);
                let s2 = u16::from_le_bytes([stk_bytes[4], stk_bytes[5]]);
                let s3 = u16::from_le_bytes([stk_bytes[6], stk_bytes[7]]);
                let s4 = u16::from_le_bytes([stk_bytes[8], stk_bytes[9]]);
                let s5 = u16::from_le_bytes([stk_bytes[10], stk_bytes[11]]);
                let psp = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_psp)));
                crate::compact_println!("DOS: CPU exception {} at CS:EIP={:04x}:{:#x} ss:sp={:04x}:{:08x} psp={:04x} (vm86={}) bytes={:02x?} stack={:04x} {:04x} {:04x} {:04x} {:04x} {:04x}",
                    n, regs.code_seg(), regs.ip32(),
                    regs.stack_seg(), regs.sp32(),
                    psp,
                    is_vm86, &bytes[..],
                    s0, s1, s2, s3, s4, s5);
                // DOS termination type 02h (critical error) | low byte = vector.
                // exit_thread copies this verbatim into parent's
                // last_child_exit_status, where AH=4Dh exposes it.
                thread::KernelAction::Exit(0x0200 | (n as i32 & 0xFF))
            }
        }
        KE::Fault => {
            if abort_burst(machine, dos, regs) {
                return thread::KernelAction::Done;
            }
            if is_vm86 {
                let lin = (regs.code_seg() as u32) * 16 + regs.ip32() as u16 as u32;
                let mut bytes = [0u8; 8];
                let _ = machine.high_copy(lin as u64, &mut bytes, false);
                // A plain `push ds` etc. cannot #GP in genuine VM86, so
                // SS:SP/flags and the last reflected IRQ help explain the
                // fault. Terminate this DOS process, not the whole kernel.
                crate::compact_println!("VM86 #GP state: ss:sp={:04x}:{:08x} flags={:#x} vm={}",
                    regs.stack_seg(), regs.sp32(), regs.flags32(),
                    regs.mode() == crate::UserMode::VM86);
                crate::compact_println!("VM86: unhandled opcode at {:04x}:{:04x} (lin={:#x}) bytes=[{:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}]",
                    regs.code_seg(), regs.ip32() as u16, lin,
                    bytes[0], bytes[1], bytes[2], bytes[3],
                    bytes[4], bytes[5], bytes[6], bytes[7]);
                thread::KernelAction::Exit(0x0200 | 13) // #GP
            } else if dos.dpmi_active {
                log_pm_gp(machine, dos, regs);
                dpmi::dispatch_dpmi_exception(machine, dos, regs, 13)
            } else {
                thread::KernelAction::Exit(0x0200 | 13) // #GP
            }
        }
        KE::PageFault { .. } => unreachable!("PageFault handled in event loop"),
        // DOS personality has no syscall ABI — segfault the thread.
        KE::Syscall => thread::KernelAction::Exit(0x0200),
    }
}


/// Give a new DOS VGA its own graphics RAM and the managed text backing.
/// Focus attachment later materializes the virtual device on hardware.
fn back_vga_window_if_emulated<A: crate::Core>(machine: &mut A) {
    // Every new DOS VGA starts detached, even on a machine that has a card.
    // Focus attachment later materializes this RAM-backed device on hardware.
    crate::kernel::memory::fresh(machine, 0xA0000 >> 12, 0x18000 >> 12);
    crate::kernel::memory::map_text_screen(machine);
}

/// COW source for top-level DOS worlds. It contains only the Rust substitute
/// BIOS and DOS-owned low memory; native video firmware has a separate
/// kernel-only workspace in `bios_display`.
pub struct DosTemplate<A: crate::Core> {
    vcpu: crate::Vcpu<A>,
    fx: A::Fx,
}

impl<A: crate::Core> DosTemplate<A> {
    pub fn new(machine: &mut A) -> Self {
        let mut regs = crate::Regs::empty();
        initialize_dos_template(machine, &mut regs);
        let mut space = A::AddressSpace::default();
        crate::kernel::memory::fork(machine, &mut space);
        machine.free_user_pages();
        Self {
            vcpu: crate::Vcpu::new(regs, space),
            fx: machine.clean_fx_template(),
        }
    }

    fn activate_clone(&mut self, machine: &mut A) {
        machine.switch_fx(&mut self.fx);
        let previous = machine.activate(core::mem::take(&mut self.vcpu.space));
        let mut child = A::AddressSpace::default();
        crate::kernel::memory::fork(machine, &mut child);
        machine.switch_fx(&mut self.fx);
        self.vcpu.space = machine.activate(child);
        let mut previous = previous;
        machine.destroy_space(&mut previous);
    }
}

/// Construct the kernel's pristine real-mode BIOS/DOS-low-memory template.
/// This is called exactly once; top-level DOS worlds COW-clone the result.
pub(crate) fn initialize_dos_template<A: crate::Core>(machine: &mut A, regs: &mut Regs) {
    crate::kernel::memory::map_dos_memory(machine);
    back_vga_window_if_emulated(machine);
    dos::setup_ivt(machine, regs);
}

/// Handles full address space setup: clean + low mem + IVT + binary load + thread init.
/// Called from kernel exec fan-out. `parent_env_data` is the parent's env block
/// snapshot (taken before the address space was torn down), or None for an
/// initial load with no parent (synthesizes default COMSPEC/PATH).
#[allow(clippy::too_many_arguments)]
pub fn exec_dos_into<A: crate::Core>(machine: &mut A, threads: &mut thread::ThreadTable<A>, tid: usize, data: Vec<u8>, is_exe: bool, args: Vec<Vec<u8>>, cmdtail: Vec<u8>, parent_env_data: Vec<u8>, parent_cwd: Vec<u8>, args0_is_dos: bool, policy: LaunchPolicy, vga: DosVideo) {
    let current = thread::get_thread(threads, tid).unwrap();
    machine.free_user_pages();
    crate::kernel::memory::map_dos_memory(machine);
    // The virtual-IF exit map (dpmi::vif) is owned by the DPMI client and made
    // fresh at each `dpmi_enter`, so a new address space starts with an empty
    // one — no global clear needed.
    back_vga_window_if_emulated(machine);
    dos::setup_ivt(machine, &mut current.kernel.vcpu);

    // The PSP environment program-name suffix — drive-qualified DOS form
    // ("C:\BIN\PROG.EXE"), which DOS extenders parse back to reopen their own EXE.
    let prog_name = args.first().expect("exec_dos_into: args[0] must be the program path");
    let mut dos_name = [0u8; dfs::DFS_PATH_MAX];
    let dos_name: &[u8] = if args0_is_dos {
        // Launcher was DOS: args[0] is already the canonical DOS path it used
        // (the real 8.3 names) — use it verbatim so it round-trips when reopened.
        // No VFS→DOS reconstruction (which mangled long non-8.3 names).
        let n = prog_name.len().min(dos_name.len());
        dos_name[..n].copy_from_slice(&prog_name[..n]);
        &dos_name[..n]
    } else {
        // Cross-personality / boot: args[0] is VFS — dosify it.
        let dos_len = dfs::vfs_to_dos(prog_name, &mut dos_name);
        &dos_name[..dos_len]
    };

    // Initialize a fresh DosState and seed the heap chain at heap_start so
    // the upcoming dos_alloc_block calls (env, then program block) carve
    // env_seg = heap_start + 1, psp_seg = env_seg + 0x10 = heap_start + 17.
    // In-place exec replaces (drops) the old DosState — release its SB
    // DMA pool binding first, else the global pool stays held forever.
    if let thread::Personality::Dos(old) = &mut current.personality {
        old.pc.audio.lock().sb.release_dma_pool(machine, &mut current.kernel.vcpu);
        let pc = &mut old.pc;
        pc.audio.lock().gus.reset(machine, &mut pc.irq_lines);
        pc.audio.lock().mpu.reset();
        pc.audio.lock().spk.reset();
    }
    // Construct directly in the personality's final storage. Keeping a
    // `new_state: DosState` local makes rustc reserve another ~16 KiB copy on
    // the kernel stack for the whole duration of this already-deep EXEC path;
    // a child launched by DN can then cross the 64 KiB stack guard. Do the
    // small post-construction DFS initialization after installation instead.
    current.personality = thread::Personality::Dos(DosState::new_boxed(machine, vga));
    {
        let dos_state = current.dos_mut();
        dos_state.tsr_session = policy.tsr_session;
        dos_state.cpu_limit_override = policy.cpu_percent;
        dos_state.pc.vga.initialize_active_address_space(machine);
        dpmi::install_kernel_ldt_slots(machine, dos_state);
        dos_state.dfs.init_from_vfs(&parent_cwd);
        dos::publish_dfs_to_dll(machine, &dos_state.dfs);
    }

    let parent_env_data = crate::kernel::text::Encoding::oem().encode(
        &alloc::string::String::from_utf8_lossy(&parent_env_data), b'?').0;
    let cmdtail = crate::kernel::text::Encoding::oem().encode(
        &alloc::string::String::from_utf8_lossy(&cmdtail), b'?').0;
    stage_dos_boot_handoff(
        machine, current, &data, is_exe, dos_name, &cmdtail, &parent_env_data,
        policy.viopl, policy.xms32k,
    );
}

/// Executor for `KernelAction::DosSynthChild`: the cross-thread half of the
/// INT-31 synth ops (reap / waitpid probe), run after the
/// caller's `dos`/`kt` borrow releases. Writes the AX/BX/CF result into the
/// live frame and stays on the caller (`None`).
#[inline(never)]
pub(crate) fn handle_synth_child<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    regs: &mut Regs,
    tid: usize,
    pid: i32,
    op: thread::DosChildOp,
) -> Option<usize> {
    use thread::DosChildOp as Op;
    match op {
        Op::Reap => {
            thread::reap(threads, machine, pid);
            regs.rax &= !0xFFFF;
            regs.clear_flag32(eflags::CF_FLAG);
        }
        Op::Waitpid => {
            let (ctid, _code) = thread::peek_zombie_child(threads, tid, pid);
            if ctid >= 0 {
                regs.rax &= !0xFFFF;                                    // AX=0 exited
                regs.rbx = (regs.rbx & !0xFFFF) | (ctid as u16) as u64; // BX=child_pid
                regs.clear_flag32(eflags::CF_FLAG);
            } else if ctid == -11 {
                regs.rax = (regs.rax & !0xFFFF) | 1;                    // AX=1 still running
                regs.clear_flag32(eflags::CF_FLAG);
            } else {
                regs.rax = (regs.rax & !0xFFFF) | (-ctid) as u64;
                regs.set_flag32(eflags::CF_FLAG);
            }
        }
    }
    None
}

/// Stage a DOS binary + boot metadata and hand off thread startup to Ring-3
/// `DOS.DLL` (`dos_boot_entry`), which initializes the MCB chain, loads the
/// `.COM` or MZ `.EXE`, populates PSP/env/cmdline, unmaps the temporary boot
/// pages, and transitions into VM86 via `rm_boot_enter_16`.
#[allow(clippy::too_many_arguments)]
fn stage_dos_boot_handoff<A: crate::Core>(
    machine: &mut A,
    thread: &mut thread::Thread<A>,
    data: &[u8],
    is_exe: bool,
    dos_name: &[u8],
    cmdtail: &[u8],
    parent_env: &[u8],
    viopl: u8,
    xms32k: bool,
) {
    let dos_state = thread.dos_mut();
    dos_state.heap_base_seg = dos::heap_start();
    machine.write::<u16>(
        dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, xms_report_limit)),
        if xms32k { i16::MAX as u16 } else { u16::MAX },
    );
    let regs = &mut thread.kernel.vcpu;
    let dos_state = match &mut thread.personality {
        thread::Personality::Dos(d) => d,
        _ => unreachable!("stage_dos_boot_handoff: expected Dos personality"),
    };
    stage_dos_boot_handoff_raw(
        machine, dos_state, regs, data, is_exe, dos_name, cmdtail,
        parent_env, dos_abi::LOWMEM_BOOT_PSP_SEG, viopl, /*reset_mcb=*/true,
    );
}

/// Low-level Ring-3 `DOS.DLL` loader handoff shared by initial DOS boot
/// (`reset_mcb = true`) and in-process `INT 21h AX=4B00h` (`reset_mcb = false`).
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_dos_boot_handoff_raw<A: crate::Core>(
    machine: &mut A,
    dos_state: &mut DosState<A>,
    regs: &mut Regs,
    data: &[u8],
    is_exe: bool,
    dos_name: &[u8],
    cmdtail: &[u8],
    parent_env: &[u8],
    parent_psp: u16,
    viopl: u8,
    reset_mcb: bool,
) {
    dos_state.cpu_pacer = if dos_state.cpu_limit_override != 0 {
        cpu_pacing::CpuPacer::from_percent(dos_state.cpu_limit_override)
    } else {
        cpu_pacing::CpuPacer::from_env(parent_env)
    };
    if dos_state.cpu_pacer.limited() {
        crate::compact_println!("DOS CPU limit: {}%", dos_state.cpu_pacer.percent());
    }
    dos_state.pc.audio.lock().sb.configure_from_env(parent_env);
    dos_state.pc.audio.lock().gus.configure_from_env(parent_env);
    dos_state.pc.audio.lock().mpu.configure_from_env(parent_env, crate::kernel::midi_bank::get());

    // Stage image at DOS_BOOT_IMAGE_BASE and DosBootMeta at DOS_BOOT_META_BASE.
    let img_pages = data.len().div_ceil(4096);
    if img_pages > 0 {
        crate::kernel::memory::fresh(machine, (dos_abi::DOS_BOOT_IMAGE_BASE as usize) / 4096, img_pages);
        machine.copy_to(dos_abi::DOS_BOOT_IMAGE_BASE as u64, data);
    }
    crate::kernel::memory::fresh(machine, (dos_abi::DOS_BOOT_META_BASE as usize) / 4096, 1);
    let mut meta = [0u8; 0x310];
    let nlen = dos_name.len().min(128);
    let clen = cmdtail.len().min(128);
    let elen = parent_env.len().min(512);
    let first_mcb = if reset_mcb { dos::heap_start() } else { dos_state.heap_base_seg };
    meta[0x00..0x04].copy_from_slice(&(data.len() as u32).to_le_bytes());
    meta[0x04..0x06].copy_from_slice(&first_mcb.to_le_bytes());
    meta[0x06..0x08].copy_from_slice(&parent_psp.to_le_bytes());
    meta[0x08..0x0A].copy_from_slice(&(nlen as u16).to_le_bytes());
    meta[0x0A..0x0C].copy_from_slice(&(clen as u16).to_le_bytes());
    meta[0x0C..0x0E].copy_from_slice(&(elen as u16).to_le_bytes());
    meta[0x0E] = u8::from(is_exe);
    meta[0x0F] = u8::from(reset_mcb);
    meta[0x10..0x10 + nlen].copy_from_slice(&dos_name[..nlen]);
    meta[0x90..0x90 + clen].copy_from_slice(&cmdtail[..clen]);
    meta[0x110..0x110 + elen].copy_from_slice(&parent_env[..elen]);
    machine.copy_to(dos_abi::DOS_BOOT_META_BASE as u64, &meta);

    *regs = Regs::empty();
    regs.ds = arch_abi::USER_DS as u64;
    regs.es = arch_abi::USER_DS as u64;
    regs.fs = 0;
    regs.gs = arch_abi::USER_DS as u64;
    regs.frame = crate::Frame64 {
        rip: (dos_abi::DOS_DLL_BASE + dos_abi::DLL_BOOT_ENTRY_OFF) as u64,
        cs: arch_abi::USER_CS as u64,
        rflags: (machine::vm86_entry_flags(u32::from(viopl) << eflags::IOPL_SHIFT) & !eflags::VM_FLAG) as u64,
        rsp: dos::dos_dll_header().main_stack_top as u64,
        ss: arch_abi::USER_DS as u64,
    };
    dos_state.on_resume(machine);
}

/// Set up the initial DOS thread for a fresh program load (no parent).
/// Used by the boot/init path; fork+exec uses `exec_dos_into` instead.
/// Returns the new tid; caller drives the event loop.
#[allow(clippy::too_many_arguments)]
pub fn run_init_program<A: crate::Core>(machine: &mut A, dos_template: &mut DosTemplate<A>, threads: &mut thread::ThreadTable<A>, buf: Vec<u8>, args: Vec<Vec<u8>>, cmdline_tail: Vec<u8>, cwd: Vec<u8>, env: Vec<u8>) -> usize {

    dos_template.activate_clone(machine);

    let t = thread::create_thread(threads, machine, None, A::AddressSpace::default(), true)
        .expect("Failed to create DOS thread");
    let tid = t.kernel.tid as usize;

    let mut dos_name = [0u8; dfs::DFS_PATH_MAX];
    let path = args.first().expect("run_init_program: args[0] must be the program path");
    let dos_len = dfs::vfs_to_dos(path, &mut dos_name);
    let dos_name = &dos_name[..dos_len];

    if let thread::Personality::Dos(old) = &mut t.personality {
        old.pc.audio.lock().sb.release_dma_pool(machine, &mut t.kernel.vcpu);
        let pc = &mut old.pc;
        pc.audio.lock().gus.reset(machine, &mut pc.irq_lines);
        pc.audio.lock().mpu.reset();
        pc.audio.lock().spk.reset();
    }
    let vga = DosVideo::Vga(EmulatedVga::initial_mode3());
    t.personality = thread::Personality::Dos(DosState::new_boxed(machine, vga));
    {
        let dos_state = t.dos_mut();
        dos_state.pc.vga.initialize_active_address_space(machine);
        dpmi::install_kernel_ldt_slots(machine, dos_state);
        dos_state.dfs.init_from_vfs(&cwd);
        dos::publish_dfs_to_dll(machine, &dos_state.dfs);
    }

    let (col, row) = lib::term::term().cursor_pos();
    Bda::set_page0_cursor(machine, col as u8, row as u8);
    // Direct launches (--cmd, boot init) bypass COMMAND.COM, so seed
    // `IfMode::Repair` (vIOPL=2) rather than the strict conforming default.
    stage_dos_boot_handoff(
        machine, t, &buf, true, dos_name, &cmdline_tail, &env, 2, false,
    );
    tid
}

/// Map an absolute DOS path (output of `DfsState::resolve`, e.g. the program
/// name carried in a `Some(Dos)` ForkExec) to its VFS form for reading. The
/// DOS-layer's single VFS translator; the generic exec layer calls this rather
/// than reaching into `dfs`. `None` if the path doesn't resolve.
pub fn dos_abs_to_vfs(dos_abs: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec![0u8; crate::kernel::vfs::PATH_KEY_MAX];
    dfs::DfsState::to_vfs_open(dos_abs, &mut out)
        .ok()
        .map(|n| out[..n].to_vec())
}

/// Map a Win32 drive-qualified path using case-insensitive long-name lookup.
pub fn windows_abs_to_vfs(path: &[u8], create: bool) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec![0u8; crate::kernel::vfs::PATH_KEY_MAX];
    let result = if create {
        dfs::DfsState::to_vfs_create_lfn(path, &mut out)
    } else {
        dfs::DfsState::to_vfs_open_lfn(path, &mut out)
    };
    result.ok().map(|n| out[..n].to_vec())
}

/// Snapshot a DOS env block (variable strings up to and including the
/// `00 00` terminator) into a heap Vec. Used so the parent's env survives
/// the COW fork's address-space teardown that happens before `map_psp` runs
/// in the child.
fn snapshot_env<A: crate::Core>(machine: &mut A, env_seg: u16) -> alloc::vec::Vec<u8> {
    let base = (env_seg as usize) << 4;
    let mut out = alloc::vec::Vec::new();
    let mut prev_was_nul = false;
    let mut i = 0usize;
    while i < 32768 {
        let b = machine.read::<u8>((base + i) as u64);
        out.push(b);
        i += 1;
        if b == 0 && prev_was_nul { break; }
        prev_was_nul = b == 0;
    }
    out
}

/// Snapshot the parent's DOS environment block for fork+exec inheritance.
/// `dos.current_psp` is always a segment; PSP[0x2C] may have been
/// converted to a selector at DPMI entry, so use `saved_rm_env` when the
/// active PSP matches the one whose env we patched.
pub fn snapshot_parent_env<A: crate::Core>(machine: &mut A, _regs: &mut Regs, dos: &thread::DosState<A>) -> alloc::vec::Vec<u8> {
    let psp_seg = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_psp)));
    let env_seg = if dos.dpmi_active {
        let saved_psp = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, dpmi_saved_rm_psp)));
        let env_ldt = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, dpmi_env_ldt_idx)));
        if env_ldt != 0 && saved_psp == psp_seg {
            machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, dpmi_saved_rm_env)))
        } else {
            dos::Psp::env_seg(machine, psp_seg)
        }
    } else {
        dos::Psp::env_seg(machine, psp_seg)
    };
    snapshot_env(machine, env_seg)
}

/// F12 / panic dump: print DPMI LDT entries and PM stack/code bytes.
/// No-op when the thread isn't a DPMI client.
/// Dump the zero-perturbation virtual-IF chain ring (F12 state key).
pub fn dump_if_ring() {
}

/// Virtual-IF activity for the focused DPMI client: windows opened, predicted
/// exits, post-tag debug traps, and instructions stepped while learning.
pub(in crate::kernel) fn vif_stats<A: crate::Core>(dos: &DosState<A>) -> Option<(u32, u32, u32, u32)> {
    dos.dpmi_active.then(|| {
        let [windows, predicted, debug_traps, steps] = dos.vif_stats;
        (windows, predicted, debug_traps, steps)
    })
}

pub(in crate::kernel) fn vif_profile_site<A: crate::Core>(_dos: &DosState<A>) -> Option<u32> {
    None
}

/// Dump the zero-perturbation GUS port-access ring (F12 state key). Pairs with
/// `dump_if_ring` to diagnose a wedged/storming GUS ISR: shows the exact
/// register cycle the handler loops on, tagged with `irq=1` for ISR-context.
pub fn dump_gus_ring() {
    machine::vgus::dump_gus_ring();
}

pub fn dump_dpmi_state<A: crate::Core>(machine: &mut A, dos: &thread::DosState<A>, regs: &Regs) {
    if !dos.dpmi_active { return; }
    crate::compact_dbg_println!("[DBG] VIF windows={} predicted={} traps={} steps={}",
        dos.vif_stats[0], dos.vif_stats[1], dos.vif_stats[2], dos.vif_stats[3]);
    for (name, sel) in [
        ("CS", regs.code_seg()), ("SS", regs.stack_seg()),
        ("DS", regs.ds as u16), ("ES", regs.es as u16),
        ("FS", regs.fs as u16), ("GS", regs.gs as u16),
    ] {
        if sel == 0 { continue; }
        if sel & 4 == 0 { continue; }
        let idx = (sel >> 3) as usize;
        if idx >= dos.ldt.len() { continue; }
        let raw = dos.ldt[idx];
        let base = dpmi::desc_base(raw);
        let limit = dpmi::desc_limit(raw);
        crate::compact_dbg_println!("[DBG] LDT {}={:04X} idx={} base={:08X} limit={:08X} raw={:016X}",
            name, sel, idx, base, limit, raw);
    }
    let cs_base = dpmi::seg_base(&dos.ldt[..], regs.code_seg());
    let ss_base = dpmi::seg_base(&dos.ldt[..], regs.stack_seg());
    let cs_32 = dpmi::seg_is_32(&dos.ldt[..], regs.code_seg());
    let ip_lin = cs_base.wrapping_add(if cs_32 { regs.ip32() } else { regs.ip32() & 0xFFFF });
    let sp_lin = ss_base.wrapping_add(regs.sp32());
    let _ = machine;
    crate::compact_dbg_println!("[DBG] code @{:08x} stack @{:08x}", ip_lin, sp_lin);
}

/// Queue an arch IRQ into this thread's virtual PIC.
pub fn queue_irq<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs, irq: crate::Irq) {
    machine::queue_irq(machine, &mut dos.pc, regs, irq);
}

/// Pump a fullscreen DOS video device. Native VGA scans itself out; an
/// emulated fullscreen VGA actively renders into the display it owns.
pub fn pump_fullscreen<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos: &mut thread::DosState<A>,
    regs: &Regs,
    now_ns: u64,
) {
    debug_assert!(dos.pc.vga.is_fullscreen());
    present::display_tick(machine, bios, &mut dos.pc, regs, now_ns, None, None);
}

/// Render state-only DOS VGA through the event loop's compositor display.
#[allow(clippy::too_many_arguments)]
pub fn render<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    dos: &mut thread::DosState<A>,
    regs: &Regs,
    now_ns: u64,
    display: &mut crate::kernel::display::Display,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    debug_assert!(!dos.pc.vga.is_fullscreen());
    present::display_tick(
        machine,
        bios,
        &mut dos.pc,
        regs,
        now_ns,
        Some(display),
        Some((desktop, endpoint)),
    );
}

pub fn surface_buffer<'a, A: crate::Core>(
    dos: &'a thread::DosState<A>,
    output_format: vga::PixelFormat,
) -> Option<crate::kernel::gui::PixelBuffer<'a>> {
    let (width, height, format, pixels) = dos.pc.scanout.surface()?;
    if format != output_format { return None; }
    crate::kernel::gui::PixelBuffer::new(width, height, width * usize::from(format.bytes_per_pixel), format, pixels).ok()
}

/// Capture a packed compositor preview of a detached DOS VGA while its
/// address space is still active. DOS fork/exec parks the parent immediately
/// afterward, so its video mappings cannot be rasterized later without a
/// context switch.
pub fn snapshot_retained_surface<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    regs: &Regs,
) {
    present::snapshot_retained_surface(machine, dos, regs);
}

/// Register a previously captured DOS preview with the retained desktop.
/// This does not move keyboard focus or raise the suspended parent.
pub fn attach_retained_surface<A: crate::Core>(
    dos: &thread::DosState<A>,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    let Some((width, height, _, _)) = dos.pc.scanout.surface() else { return };
    present::attach_retained_vga_surface(width, height, desktop, endpoint);
}

/// Per-slice audio device service (trigger IRQs, DMA-probe completions, GF1
/// timers and MPU drain) without running the PCM mixer.
pub fn audio_service<A: crate::Core>(
    machine: &mut A,
    dos: &mut thread::DosState<A>,
    now_ns: u64,
    dt_ns: u64,
    pushed: u64,
) {
    machine::audio_service(machine, &mut dos.pc, now_ns, dt_ns, pushed);
}

/// Try to deliver one pending interrupt from the virtual PIC. IRQ delivery
/// is uniform regardless of the client's current mode: `deliver_pm_irq`
/// snapshots the client state on a kernel IRQ stack and switches to the
/// handler at `pm_vectors[vec].sel:off`. When the handler IRETs it lands at
/// `SLOT_RESUME_CONTINUATION`, which restores the client's original state
/// (VM86 or PM). If `pm_vectors[vec]` is the default stub (no PM handler
/// installed), `vector_stub_reflect` reflects the IRQ to BIOS via
/// `reflect_int_to_real_mode` first, then returns through the same continuation
/// resume path. BIOS executes on a kernel-owned RM frame allocated from
/// host_stack, never on the client's own stack.
pub fn raise_pending<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs) {
    let now = machine.now();
    if crate::kernel::platform::user_tsc_clock().is_none() {
        machine.write::<u64>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, fallback_now)), now);
    }
    // Keep timer/keyboard delivery from spending the DSP delay inside an IRQ
    // handler. The short step sequence models time passing in the interrupted
    // program, where probe drivers perform their result-byte bookkeeping.
    if dos.tf_sources & TF_DELAY != 0 {
        regs.clear_flag32(eflags::VIP_FLAG);
        return;
    }
    let resume_park_ip = ControlSlot::ResumeContinuation.offset() as u32;
    let vm86 = regs.mode() == crate::UserMode::VM86;
    let in_rom = if vm86 {
        regs.code_seg() == dos::ROM_SEG
    } else {
        regs.code_seg() == dos_abi::ROM_SEL
    };
    let ip = regs.ip32();
    let at_resume_park = in_rom && ip == resume_park_ip;
    let in_rm_bridge = (in_rom
        && ip >= dos_abi::ROM_RETF16_OFF
        && ip < u32::from(dos_abi::ROM_VM86_RESUME_END_OFF))
        || (vm86 && regs.code_seg() == 0 && ip == dos_abi::LOWMEM_VM86_RESUME_ADDR + 0x2A);
    let in_dos_dll = !vm86 && regs.code_seg() == arch_abi::USER_CS;
    if at_resume_park || in_dos_dll || in_rm_bridge {
        // Never inject a virtual IRQ or mouse callback while inside Ring-3
        // DOS.DLL / trap reflection or any `rm_bridge.asm` mode/stack-switch
        // trampoline (`rm_toggle_vm86`, `rm_to_dll_16`, `rm_from_dll_16`,
        // `rm_resume_vm86`, etc.): those paths execute on the 32-byte
        // `dpmi_toggle_stack` (`0000:0D30`) or private `SS=0` bridge stack
        // (`0000:1800..1A00`). Do NOT latch VIP here: `rm_resume_vm86` /
        // `rm_from_dll_16` execute `popf`/`iret` under VME, which would trap
        // #GP(0) with VIP=1 while still inside the bridge.
        regs.clear_flag32(eflags::VIP_FLAG);
        if dos.pc.has_pending_ring_work(now) {
            dos.pc.event_deferred = true;
            if in_dos_dll {
                machine.write::<u8>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, irq_deferred)), 1);
            }
        }
        return;
    }

    let mut sm_buf = [0u8; dos_abi::SharedMouseState::SIZE];
    machine.copy_from(dos_abi::DLL_MOUSE_STATE_ADDR as u64, &mut sm_buf);
    let sm = dos_abi::SharedMouseState::from_bytes(sm_buf);
    let vif = regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0;
    let vip = regs.frame.rflags & (eflags::VIP_FLAG as u64) != 0;
    let mouse_ready = vif
        && !dos.pc.mouse.cb_in_flight
        && sm.initialized != 0
        && sm.cb_mask & sm.pending_cond != 0;
    if mouse_ready {
        regs.clear_flag32(eflags::VIP_FLAG);
        dos.pc.mouse.cb_in_flight = true;
        enter_user_irq(machine, regs, 8, 0);
        return;
    }

    let needs_poll = now >= dos.pc.next_timer_ns
        || dos.pc.has_keys()
        || dos.pc.irq_lines.has_changes()
        || (dos.pc.irq_pending && (vif || !vip))
        || (!dos.pc.irq_pending && vip);
    if !needs_poll {
        if !dos.pc.irq_pending {
            regs.clear_flag32(eflags::VIP_FLAG);
        }
        return;
    }

    let mut ring = dos_abi::UserEventRing::new();
    let ring_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut ring as *mut dos_abi::UserEventRing).cast::<u8>(),
            core::mem::size_of::<dos_abi::UserEventRing>(),
        )
    };
    machine.copy_from(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, event_ring)), ring_bytes);
    while let Some(key) = dos.pc.peek_key() {
        if !ring.push(dos_abi::USER_EV_KEY, u32::from(key.to_u16())) {
            break;
        }
        let _ = dos.pc.pop_key();
    }
    let (raised, cleared) = dos.pc.irq_lines.take_changes();
    for irq in 0..16u32 {
        if raised & (1 << irq) != 0 {
            let _ = ring.push(dos_abi::USER_EV_HW_IRQ_RAISE, irq);
        }
        if cleared & (1 << irq) != 0 {
            let _ = ring.push(dos_abi::USER_EV_HW_IRQ_CLEAR, irq);
        }
    }
    if now >= dos.pc.next_timer_ns {
        let _ = ring.push(dos_abi::USER_EV_TICK, 0);
    }
    let ring_bytes_out = unsafe {
        core::slice::from_raw_parts(
            (&ring as *const dos_abi::UserEventRing).cast::<u8>(),
            core::mem::size_of::<dos_abi::UserEventRing>(),
        )
    };
    machine.copy_to(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, event_ring)), ring_bytes_out);
    machine.write::<u64>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, fallback_now)), now);
    dos.pc.event_deferred = false;
    enter_user_irq(machine, regs, 3, 0);
}

// ── Block-allocator helpers used by INT 21h handlers in `dos.rs` ────────
//
// Convention (matches real DOS):
// Conventional-memory MCB chain (`[heap_base_seg .. 0xA000)`):
// The real DOS MCB headers in conventional memory are the single source of
// truth, shared between Ring-3 `DOS.DLL` (`AH=48h/49h/4Ah/58h`) and the kernel
// (`EXEC`/Win16) via `dos_abi::mcb`.

struct CoreMcbMem<'a, A: crate::Core>(&'a mut A);

impl<A: crate::Core> dos_abi::mcb::McbMem for CoreMcbMem<'_, A> {
    #[inline]
    fn read_u8(&self, linear: u32) -> u8 { self.0.read::<u8>(linear as u64) }
    #[inline]
    fn read_u16(&self, linear: u32) -> u16 { self.0.read::<u16>(linear as u64) }
    #[inline]
    fn write_u8(&mut self, linear: u32, val: u8) { self.0.write::<u8>(linear as u64, val); }
    #[inline]
    fn write_u16(&mut self, linear: u32, val: u16) { self.0.write::<u16>(linear as u64, val); }
}

fn dos_reset_blocks<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, base_seg: u16) {
    dos.heap_base_seg = base_seg;
    dos::set_first_mcb_seg(machine, base_seg);
    dos_abi::mcb::reset(&mut CoreMcbMem(machine), base_seg);
}

fn dos_keep_resident_block<A: crate::Core>(machine: &mut A, dos: &DosState<A>, seg: u16, paras: u16, owner: u16) {
    dos_abi::mcb::keep_resident(&mut CoreMcbMem(machine), dos.heap_base_seg, seg, paras, owner);
}

/// Descriptor state at a client #GP: which selectors were loaded, what they
/// actually covered, and where the Voodoo aperture sits — enough to say
/// whether the faulting address was simply past a limit. First few only: a
/// client that GPs repeatedly must not flood the log.
fn log_pm_gp<A: crate::Core>(machine: &mut A, dos: &thread::DosState<A>, regs: &Regs) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static SEEN: AtomicU32 = AtomicU32::new(0);
    if SEEN.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    let seg = |sel: u16| -> (u32, u32) {
        match dpmi::valid_ldt_selector_idx(&dos.ldt_alloc, sel) {
            Some(idx) => {
                let d = dos.ldt[idx];
                (dpmi::desc_base(d), dpmi::desc_limit(d))
            }
            None => (0, 0),
        }
    };
    let (cs_b, cs_l) = seg(regs.code_seg());
    let (ds_b, ds_l) = seg(regs.ds as u16);
    let (es_b, es_l) = seg(regs.es as u16);
    let (ss_b, ss_l) = seg(regs.stack_seg());
    let ip = if dpmi::seg_is_32(&dos.ldt[..], regs.code_seg()) {
        regs.ip32()
    } else {
        regs.ip32() & 0xffff
    };
    let mut bytes = [0u8; 12];
    machine.copy_from(cs_b.wrapping_add(ip) as u64, &mut bytes);
    let sp = if dpmi::seg_is_32(&dos.ldt[..], regs.stack_seg()) {
        regs.sp32()
    } else {
        regs.sp32() & 0xffff
    };
    let mut stack = [0u8; 24];
    machine.copy_from(ss_b.wrapping_add(sp) as u64, &mut stack);
    crate::compact_println!(
        "[#GP] cs={:04x}:{:#x} err={:#x} bytes={:02x?} eax={:#x} ebx={:#x} esi={:#x}",
        regs.code_seg(), regs.ip32(), regs.err_code, &bytes[..], regs.rax as u32,
        regs.rbx as u32, regs.rsi as u32,
    );
    crate::compact_println!(
        "[#GP] cs={:04x} base={:#x} limit={:#x} | ds={:04x} base={:#x} limit={:#x}",
        regs.code_seg(), cs_b, cs_l, regs.ds as u16, ds_b, ds_l
    );
    crate::compact_println!(
        "[#GP] es={:04x} base={:#x} limit={:#x} | ss={:04x} base={:#x} limit={:#x} | voodoo aperture={:x?}",
        regs.es as u16, es_b, es_l, regs.stack_seg(), ss_b, ss_l,
        dos.pc.voodoo.as_ref().and_then(|voodoo| voodoo.linear_base)
    );
    crate::compact_println!("[#GP] stack={:02x?}", &stack[..]);
    // FF /3 with a disp32 operand is an indirect far call. The instruction
    // bytes alone do not reveal whether its memory operand names a null,
    // missing, or otherwise invalid selector.
    if bytes[0] == 0xFF && bytes[1] == 0x1D {
        let disp = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let addr = ds_b.wrapping_add(disp) as usize;
        let target_off = machine.read::<u32>(addr as u64);
        let target_sel = machine.read::<u16>((addr + 4) as u64);
        let index = (target_sel >> 3) as usize;
        let raw = if target_sel & 0x04 != 0 {
            dos.ldt.get(index).copied()
        } else {
            None
        };
        if let Some(raw) = raw {
            crate::compact_println!(
                "[#GP] far-call [{:08X}] = {:04X}:{:08X} ldt[{}]={:016X}",
                addr, target_sel, target_off, index, raw
            );
        } else {
            crate::compact_println!(
                "[#GP] far-call [{:08X}] = {:04X}:{:08X} ldt[{}]=unavailable",
                addr, target_sel, target_off, index
            );
        }
    }
}

/// Runtime bytes for a protected-mode #UD.  DOS extenders print the selector
/// and offset, but that alone cannot distinguish an actually invalid encoding
/// from damaged code or a bad resume point.
fn log_pm_ud<A: crate::Core>(machine: &mut A, dos: &thread::DosState<A>, regs: &Regs) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static SEEN: AtomicU32 = AtomicU32::new(0);
    if SEEN.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    let selector = regs.code_seg();
    let (base, limit) = if regs.mode() == crate::UserMode::VM86 {
        (u32::from(selector) << 4, 0xFFFF)
    } else {
        match dpmi::valid_ldt_selector_idx(&dos.ldt_alloc, selector) {
            Some(idx) => {
                let descriptor = dos.ldt[idx];
                (dpmi::desc_base(descriptor), dpmi::desc_limit(descriptor))
            }
            None => (A::seg_base(selector), 0),
        }
    };
    let ip = regs.ip32();
    let linear = base.wrapping_add(ip);
    let mut bytes = [0u8; 16];
    machine.copy_from(linear as u64, &mut bytes);
    let mut preceding = [0u8; 8];
    machine.copy_from(linear.wrapping_sub(preceding.len() as u32) as u64, &mut preceding);
    crate::compact_println!(
        "[#UD] vm86={} cs={:04x}:{:#x} linear={:#x} limit={:#x} bytes={:02x?} before={:02x?}",
        regs.mode() == crate::UserMode::VM86, selector, ip, linear, limit, &bytes[..], &preceding[..]
    );
}

pub use dfs::{configure_drive, reset_configured_drives};
pub(crate) use dos::read_pm_vector;

/// Release Ring-3 extended-memory blocks and physical-device mappings
/// matching `owner` (or all of them when `owner` is `None`, on thread exit).
fn release_dll_extmem<A: crate::Core>(machine: &mut A, owner: Option<u32>) {
    let base = dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, extmem));
    let mut n = (machine.read::<u32>(base + 8) as usize).min(dos_abi::EXTMEM_MAX_BLOCKS);
    let mut i = 0usize;
    while i < n {
        let slot = base + 16 + (i as u64) * 12;
        if owner.is_none_or(|o| machine.read::<u32>(slot + 8) == o) {
            let blk_base = machine.read::<u32>(slot);
            let blk_size = machine.read::<u32>(slot + 4);
            // DOS.DLL's table is client-writable: only reset a range a
            // program could own.
            let (vpage, count) = ((blk_base >> 12) as usize, (blk_size >> 12) as usize);
            if blk_size > 0 && crate::kernel::memory::user_pages(vpage, count) {
                crate::kernel::memory::reset(machine, vpage, count);
            }
            n -= 1;
            if i < n {
                let last = base + 16 + (n as u64) * 12;
                let lb = machine.read::<u32>(last);
                let ls = machine.read::<u32>(last + 4);
                let lo = machine.read::<u32>(last + 8);
                machine.write::<u32>(slot, lb);
                machine.write::<u32>(slot + 4, ls);
                machine.write::<u32>(slot + 8, lo);
            }
            let last = base + 16 + (n as u64) * 12;
            machine.write::<u32>(last, 0);
            machine.write::<u32>(last + 4, 0);
            machine.write::<u32>(last + 8, 0);
        } else {
            i += 1;
        }
    }
    machine.write::<u32>(base + 8, n as u32);
    for idx in 0..dos_abi::MAX_PHYS_MAPPINGS {
        let slot = dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, phys_map)) + (idx as u64) * 20;
        let pc = machine.read::<u32>(slot + 12);
        if pc != 0 && owner.is_none_or(|o| machine.read::<u32>(slot + 16) == o) {
            let vb = machine.read::<u32>(slot + 8);
            if crate::kernel::memory::user_pages((vb >> 12) as usize, pc as usize) {
                crate::kernel::memory::reset(machine, (vb >> 12) as usize, pc as usize);
            }
            for w in 0..5u64 {
                machine.write::<u32>(slot + w * 4, 0);
            }
        }
    }
}

// Win16 shares the same PM DOS state, selector decoder, handle table, and
// interrupt continuations as a 16-bit DOS extender.
pub(crate) fn new_win16<A: crate::Core>(machine: &mut A, psp: u16) -> alloc::boxed::Box<DosState<A>> {
    initialize_dos_template(machine, &mut Regs::empty());
    let mut dos = DosState::new_boxed(machine, DosVideo::Vga(EmulatedVga::initial_mode3()));
    dpmi::install_kernel_ldt_slots(machine, &mut dos);
    dos.pm_dos = true;
    machine.write::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_psp)), psp);
    let dta = (u32::from(psp) << 4) + 0x80;
    machine.write::<u32>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, dta)), dta);
    machine.write::<u8>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, win16_mode)), 1);
    dos::publish_dfs_to_dll(machine, &dos.dfs);
    dos::init_win16_psp(machine, psp);
    dos_reset_blocks(machine, &mut dos, dos::heap_start());
    // The NE loader keeps its PSP and environment in these two adjacent pages.
    dos_keep_resident_block(machine, &dos, psp, 0x200, psp);
    dos
}
pub(crate) fn enter_win16_dos_dll<A: crate::Core>(
    machine: &mut A,
    dos: &DosState<A>,
    regs: &mut Regs,
    vec: u8,
) -> thread::KernelAction {
    let ss = regs.frame.ss as u16;
    let base = dpmi::seg_base(&dos.ldt[..], ss);
    let stack_is_32 = dpmi::seg_is_32(&dos.ldt[..], ss);
    let sp_in = regs.sp32();
    let sp = if stack_is_32 {
        sp_in.wrapping_sub(16)
    } else {
        (sp_in & !0xFFFF) | ((sp_in as u16).wrapping_sub(16) as u32)
    };
    let eff_sp = if stack_is_32 { sp } else { sp & 0xFFFF };
    let addr = base.wrapping_add(eff_sp) as u64;
    machine.write::<u32>(addr, vec as u32);
    machine.write::<u32>(addr + 4, regs.ip32());
    machine.write::<u32>(addr + 8, regs.code_seg() as u32);
    machine.write::<u32>(addr + 12, machine::guest_flags(regs));
    regs.set_sp32(sp);
    regs.set_cs32(arch_abi::USER_CS as u32);
    regs.set_ip32(dos_abi::DOS_DLL_BASE + dos_abi::DLL_WIN16_ENTRY_OFF);
    thread::KernelAction::Done
}

pub(crate) fn win16_int21<A: crate::Core>(
    machine: &mut A, _bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>, dos: &mut DosState<A>, regs: &mut Regs,
) -> thread::KernelAction {
    let ah = (regs.rax >> 8) as u8;
    if matches!(ah, 0x00 | 0x4c) {
        return thread::KernelAction::Exit(if ah == 0 { 0 } else { regs.rax as u8 as i32 });
    }
    // DOS EXEC/TSR replace the real-mode process context. Windows process
    // creation uses WinExec/CreateProcess instead; never corrupt the NE image.
    if matches!(ah, 0x31 | 0x4b) {
        regs.rax = (regs.rax & !0xffff) | 1;
        regs.set_flag32(eflags::CF_FLAG);
        return thread::KernelAction::Done;
    }
    dos::sync_win16_handles(machine, kt, dos);
    dos::publish_dfs_to_dll(machine, &dos.dfs);
    enter_win16_dos_dll(machine, dos, regs, 0x21)
}

pub(crate) fn win16_int21_fallback<A: crate::Core>(
    machine: &mut A, bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>, dos: &mut DosState<A>, regs: &mut Regs,
) -> thread::KernelAction {
    // Direct NE calls and Wine's flat DLL adapter use their own return width.
    push_iret_frame(machine, &dos.ldt[..], regs, A::seg_is_32(regs.code_seg()),
        regs.ip32(), regs.code_seg(), machine::guest_flags(regs));
    dos::pmdos_int21_handler(machine, bios, kt, dos, regs)
}

/// Wine's DOS-memory adapter uses the same allocation ledger as INT 21h.
pub(crate) fn win16_memory<A: crate::Core>(machine: &mut A, dos: &DosState<A>,
    op: u32, address: u32, bytes: u32, exact: bool) -> u32
{
    if op == 0 { return 1; } // new_win16 already installed the DOS memory image.
    if op == 4 {
        return u32::from(dos_abi::mcb::largest_free(&mut CoreMcbMem(machine), dos.heap_base_seg)) * 16;
    }
    let paras = match bytes.checked_add(15).map(|n| n / 16).and_then(|n| u16::try_from(n).ok()) {
        Some(n) => n, None => return if op == 3 { u32::MAX } else { 0 },
    };
    if op == 1 {
        let strategy = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, alloc_strategy)));
        let owner = machine.read::<u16>(dos::dos_dll_data_addr(core::mem::offset_of!(dos_abi::DosDllData, current_psp)));
        return dos_abi::mcb::alloc(&mut CoreMcbMem(machine), dos.heap_base_seg, owner, paras, strategy)
            .map_or(0, |seg| u32::from(seg) * 16);
    }
    if address & 15 != 0 || address >= 0xa0000 { return if op == 3 { u32::MAX } else { 0 }; }
    let seg = (address / 16) as u16;
    if op == 2 { return dos_abi::mcb::free(&mut CoreMcbMem(machine), dos.heap_base_seg, seg).is_ok() as u32; }
    if op == 3 {
        return match dos_abi::mcb::resize(&mut CoreMcbMem(machine), dos.heap_base_seg, seg, paras) {
            Ok(()) => u32::from(paras) * 16,
            Err((8, max)) if !exact => dos_abi::mcb::resize(&mut CoreMcbMem(machine), dos.heap_base_seg, seg, max)
                .map_or(u32::MAX, |_| u32::from(max) * 16),
            Err(_) => u32::MAX,
        };
    }
    0
}
