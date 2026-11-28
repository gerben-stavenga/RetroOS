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
use pinned_init::{InPlaceInit, init, init_array_from_fn, init_zeroed};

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
pub(crate) mod ipx;
mod dfs;
mod machine;
pub(crate) use machine::AudioDevices;
pub(crate) use machine::vvoodoo::VoodooOutput;
mod present;
pub(crate) mod planar;
mod xms;
mod ems;
mod memory;
// The DOS ABI core (INT 21h/33h services). Named `dosabi` rather than `dos` so
// it does not shadow its parent module; `dos` stays a local alias for the many
// in-file references.
#[path = "dos.rs"]
mod dosabi;
use self::dosabi as dos;
mod mode_transitions;

pub use machine::vsb::SbDevice;
pub use machine::vga::physical_vga_present;
pub(crate) use machine::vga::release_fullscreen;
pub(crate) use machine::vga::reserve_live_vram;
pub(crate) use machine::vga::{scanout_epoch};
use crate::kernel::bios_display::{DosVideo, EmulatedVga};
pub(crate) use dos::dos_to_unix_datetime;
/// FS-layout policy: DOS C: → this VFS subtree. Set once at boot from
/// BootConfig.c_root; read by the DN/CONFIG launch paths.
pub use dfs::{c_root, set_c_root};
pub(crate) use dfs::{configure_c_root, DFS_PATH_MAX, vfs_to_dos, extra_drive_prefix, drive_available};
pub(crate) use dos::win16_multiplex;
pub(crate) use bios::win16_int1a;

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
#[allow(unused_imports)]
use dos::{
    ControlSlot, ROM_BASE, ROM_SEG, ROM_VEC_OFF, ROM_VEC_COUNT, ROM_CTRL_OFF, ROM_CTRL_COUNT,
    ROM_HLT_OFF, vector_slot_off,
    host_stack_base, host_stack_size, host_stack_empty_sp,
    EXC_STACK_TOP, EXC_STACK_SLOT,
    rm_stack_base, rm_stack_size, rm_stack_seg, rm_stack_align_offset,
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
///   - `pc`: PC machine virtualization (policy-free peripherals — vpic/vpit/vkbd/vga,
///     A20 gate, HMA pages, skip_irq latch, e0 scancode-prefix latch). Shared by
///     both the DOS personality and DPMI.
///   - DOS personality fields (flattened): PSP tracking, DTA, heap/free segment,
///     XMS/EMS state, FindFirst/FindNext state, exec-parent chain.
///   - `dpmi`: optional DPMI protected-mode state (LDT, memory blocks, callbacks).
pub struct DosState<A: crate::Core> {
    pub(crate) ipx: ipx::IpxState,
    /// Policy-free PC machine state: virtual 8259 PIC, 8253 PIT, PS/2 keyboard,
    /// VGA register set, A20 gate, HMA page tracking.
    ///
    /// Boxed: `PcMachine` is tens of KB of device state (VGA, GUS, the Voodoo)
    /// and `DosState` is built by value on the 64 KB kernel stack every time a
    /// program is exec'd. Inline, construction alone hits the guard page.
    pub pc: alloc::boxed::Box<machine::PcMachine>,

    pub dta: u32,
    pub heap_seg: u16,
    pub heap_base_seg: u16,
    pub alloc_strategy: u16,
    pub umb_link_state: u16,
    /// Current PSP segment as seen by INT 21h/AH=50h (set), 51h (get), 62h (get).
    pub current_psp: u16,
    pub dos_pending_char: Option<u8>,
    /// INT 9's register image while its optional INT 15/AH=4F interception
    /// call is executing. A ROM INT 9 saves these around the subcall; our
    /// host-Rust BIOS resumes it later through SLOT_KBD_INTERCEPT_RETURN.
    int09_registers: [u64; 11],
    bios_keyboard: lib::keyboard::State,
    /// Last child termination status (INT 21h/AH=4Dh): AL = code, AH = type.
    pub last_child_exit_status: u16,
    /// Most recent failed INT 21h call, returned by AH=59h.
    pub last_dos_error: u16,
    pub exec_parent: Option<ExecParent>,
    /// A DOS session begun by the outer /C or /B shell. Nested interpreters
    /// EXEC in this address space so resident code and interrupt hooks remain
    /// visible until the launched program exits.
    pub tsr_session: bool,
    pub cpu_pacer: cpu_pacing::CpuPacer,
    pub cpu_limit_override: u8,
    pub xms: Option<alloc::boxed::Box<xms::XmsState>>,
    pub ems: Option<alloc::boxed::Box<ems::EmsState>>,
    /// One committed extended-memory pool shared by XMS, EMS and every DPMI
    /// client (including suspended parents across nested EXEC).
    pub memory: memory::DosMemory,
    /// FCB-FindFirst (AH=11h/12h) search state. Still a single enumeration:
    /// the FCB surface has nowhere better to keep a cursor, and no DOS program
    /// we run interleaves FCB searches. The handle-based AH=4Eh/4Fh path uses
    /// `searches` below instead.
    pub find_path: [u8; 96],
    pub find_path_len: u8,
    pub find_idx: u16,
    /// Active AH=4Eh enumerations. See `DosSearch`.
    pub searches: [DosSearch; DOS_SEARCH_SLOTS],
    /// Round-robin allocation cursor for `searches`.
    pub search_next: u8,
    /// FCB-FindFirst (AH=11h) state remembered across to FindNext (AH=12h):
    /// the drive number to report in the DTA result FCB and whether the
    /// caller used an extended FCB (0xFF prefix in their input FCB) so the
    /// DTA write reproduces the same prefix layout.
    pub fcb_search_drive: u8,
    pub fcb_search_ext: bool,

    /// DOS File System wrapper — sole DOS↔VFS translator.
    /// Tracks cwd in DOS form (uppercase, backslashes, no drive/root).
    pub dfs: dfs::DfsState,
    pub dos_blocks: alloc::vec::Vec<DosMemBlock>,

    /// PMDOS infrastructure — always present, independent of whether a DPMI
    /// client has entered. Hosts the LDT (with kernel-owned slots populated
    /// at thread init) and the PM interrupt-vector table (default-filled with
    /// vector-stub entries). A DPMI client layers its CLIENT_CS/DS/SS plus
    /// dynamic allocations on top; `dos.dpmi.is_some()` marks that layering.
    pub ldt: alloc::boxed::Box<[u64; dpmi::LDT_ENTRIES]>,
    pub ldt_alloc: [u32; dpmi::LDT_ENTRIES / 32],
    /// Downward-growing allocator for DPMI 0800h physical mappings. Shared
    /// across nested EXEC clients because their mappings coexist in this
    /// address space while the parent's DPMI state is suspended.
    pub dpmi_phys_next: u32,
    /// Exact RM IVT values most recently returned through PM INT 21h/AH=35h.
    /// PM callers receive LOW_MEM_SEL:linear for addressability, but AH=25h
    /// must round-trip that value back to the original real seg:off where
    /// possible because interrupt handlers can depend on their CS:IP shape.
    pub pm_rm_vector_shadow: [(u16, u16, u16); 256],

    pub dpmi: Option<alloc::boxed::Box<dpmi::DpmiState>>,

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
    /// Clock for clients without a guest BIOS timer ISR (Win16).
    pub host_clock: Option<(u64, u64)>,
    pub bios_clock: Option<(u32, u64)>,

    /// LIFO stack of suspended DOS continuations. A syscall that cannot finish
    /// synchronously moves its original return frame here with its callback,
    /// then returns its active interrupt frame normally to `SLOT_RESUME`.
    /// Nested IRQs therefore see a balanced guest stack and may suspend in the
    /// same way; while nonempty, the active continuation waits at the stub.
    /// The closure returns `Some(next)` to stay parked with a new model,
    /// or `None` to signal completion (SLOT_RESUME then enters the stored
    /// return computation). The return-based contract makes
    /// the "still waiting vs done" decision explicit at every call site
    /// instead of leaning on unrelated process state.
    pub suspended_calls: alloc::vec::Vec<SuspendedCall<A>>,
}

/// The boxed retry closure inside a [`ResumeCallback`].
type ResumeFn<A> = dyn FnOnce(
    &mut A,
    &mut thread::KernelThread<A>,
    &mut DosState<A>,
    &mut Regs,
) -> Option<ResumeCallback<A>>;

/// Block-and-retry closure stored in a [`SuspendedCall`]. Wrapped in a newtype
/// so the FnOnce can return another `ResumeCallback` (recursive type).
pub struct ResumeCallback<A: crate::Core>(pub alloc::boxed::Box<ResumeFn<A>>);

/// The guest computation following a suspended interrupt. The original frame
/// has already returned to the mode-appropriate `SLOT_RESUME`; completion
/// restores this target directly instead of reaching into the guest stack.
#[derive(Clone, Copy)]
pub enum DosReturnFrame {
    Vm86 { ip: u16, cs: u16, flags: u16 },
    Protected { eip: u32, cs: u16, eflags: u32 },
}

/// One delimited DOS continuation: delayed work plus the computation to enter
/// when that work completes. Nested suspensions naturally form a LIFO stack.
pub struct SuspendedCall<A: crate::Core> {
    pub callback: ResumeCallback<A>,
    pub return_frame: DosReturnFrame,
}

#[derive(Clone, Copy)]
pub struct DosMemBlock {
    pub seg: u16,
    pub paras: u16,
    pub owner: u16,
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
            ipx: ipx::IpxState::new(),
            pc: machine::PcMachine::new_boxed(machine, vga),
            dta: 0,
            heap_seg: 0xA000,
            heap_base_seg: 0xA000,
            alloc_strategy: 0,
            umb_link_state: 0,
            current_psp: dos::heap_start() + 0x10,
            dos_pending_char: None,
            int09_registers: [0; 11],
            bios_keyboard: lib::keyboard::State::new(),
            last_child_exit_status: 0,
            last_dos_error: 0,
            exec_parent: None,
            tsr_session: false,
            cpu_pacer: cpu_pacing::CpuPacer::default(),
            cpu_limit_override: 0,
            xms: None,
            ems: None,
            memory: memory::DosMemory::new(),
            find_path <- init_zeroed(),
            find_path_len: 0,
            find_idx: 0,
            searches <- init_array_from_fn(|_| DosSearch::new()),
            search_next: 0,
            fcb_search_drive: 0,
            fcb_search_ext: false,
            dfs: dfs::DfsState::new(),
            dos_blocks: alloc::vec::Vec::new(),
            ldt,
            ldt_alloc <- init_zeroed(),
            dpmi_phys_next: dpmi::PHYS_MAP_TOP,
            pm_rm_vector_shadow <- init_zeroed(),
            dpmi: None,
            tf_sources: 0,
            pm_dos: false,
            host_clock: None,
            bios_clock: None,
            suspended_calls: alloc::vec::Vec::new(),
        }))
        .unwrap_or_else(|_| handle_alloc_error(Layout::new::<Self>()))
    }

    /// Process a raw PS/2 scancode — queue as virtual keyboard IRQ.
    pub fn process_key(&mut self, machine: &mut A, regs: &mut Regs, scancode: u8) {
        machine::queue_irq(machine, &mut self.pc, regs, crate::Irq::Key(scancode));
    }

    /// Per-thread cleanup at exit: free EMS-backed pages, drop XMS/EMS
    /// state. The screen snapshot is handled by `suspend`, which `exit_thread`
    /// calls separately before `arch_user_clean` unmaps the 0xA0000
    /// framebuffer. Called from `thread::exit_thread`.
    pub fn on_exit(&mut self, machine: &mut A, regs: &mut Regs, capture_vga: bool) {
        planar::uninstall(machine);
        self.exec_parent = None; // Release descriptors owned by suspended EXEC parents.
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
        if let Some(ref mut dpmi) = self.dpmi {
            dpmi.unmap_all_physical(machine);
            self.memory.release_owner(machine, dpmi.memory_owner());
        }
        if let Some(ref mut ems) = self.ems {
            ems.free_all_pages(machine);
        }
        self.memory.release_owner(machine, memory::EMS_OWNER);
        self.memory.release_owner(machine, memory::XMS_OWNER);
        self.ems = None;
        self.xms = None;
        let pc = &mut self.pc;
        pc.audio.lock().gus.reset(machine, &mut pc.vpic);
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
        display: crate::kernel::display::DisplayHandoff,
    ) {
        machine::vga::acquire_fullscreen_replace(&mut self.pc.vga, machine, display);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
    }

    pub(crate) fn adopt_child_video(
        &mut self,
        machine: &mut A,
        video: DosVideo,
        bios_video: BdaVideo,
    ) {
        self.pc.vga.acquire_parent_replace(machine, video, bios_video);
        dpmi::refresh_physical_mappings(machine, self);
        planar::install(machine, &self.pc.vga);
    }

}

/// How many AH=4Eh enumerations may be live at once.
pub const DOS_SEARCH_SLOTS: usize = 8;

/// One active FindFirst/FindNext enumeration.
///
/// Real DOS keeps the resume cursor in the caller's own DTA, which is what
/// lets a program run several searches at once by swapping DTAs between
/// calls — file managers do exactly that, walking a directory while stat-ing
/// entries through a second DTA. Holding a single cursor in `DosState`
/// instead makes the two searches silently consume each other's entries.
///
/// The search path (up to 96 bytes) will not fit in the DTA's 21-byte
/// reserved area, so it stays here and the DTA carries a slot id, a
/// generation and the cursor — enough to identify *which* search a given DTA
/// belongs to and where it had got to.
#[derive(Clone)]
pub struct DosSearch {
    pub path: Vec<u8>,
    /// FindFirst's CX attribute mask. Directories are returned only when the
    /// caller includes ATTR_DIRECTORY (10h); FindNext has no CX parameter, so
    /// the mask belongs to the saved enumeration.
    pub attributes: u8,
    /// Bumped every time the slot is reused, so a DTA left over from a
    /// finished search cannot resume whatever now occupies its slot.
    pub generation: u8,
    pub in_use: bool,
}

impl DosSearch {
    pub const fn new() -> Self {
        DosSearch { path: Vec::new(), attributes: 0, generation: 0, in_use: false }
    }
}

impl Default for DosSearch {
    fn default() -> Self {
        Self::new()
    }
}

/// Saved parent state for returning from EXEC'd child.
/// Chained via `prev` so nested exec works (e.g. DN.COM→DN.PRG→gfx.com).
pub struct ExecParent {
    pub(crate) files: thread::SavedFdTable,
    pub cpu_pacer: cpu_pacing::CpuPacer,
    pub cpu_limit_override: u8,
    /// PSP loaded by this EXEC. A guest-created AH=55h child may run inside
    /// it without ending the EXEC relationship when that child terminates.
    pub child_psp: u16,
    pub ss: u16,
    pub sp: u16,
    pub ds: u16,
    pub es: u16,
    pub heap_seg: u16,
    pub heap_base_seg: u16,
    pub psp: u16,
    pub dta: u32,
    pub dos_blocks: alloc::vec::Vec<DosMemBlock>,
    /// Real-mode IVT entries owned by kernel services. PM parents may have
    /// installed transient hooks into their own address space; the child runs
    /// with clean kernel stubs and normal exits restore the parent view.
    pub ivt_vectors: [(u8, u16, u16); 12],
    /// Parent's DPMI state, suspended during child execution. Per DPMI 0.9:
    /// each DPMI client has independent state (LDT, pm_vectors, etc.); a
    /// DPMI parent's state must not be observable to a (non-DPMI) child.
    /// Restored on `exec_return`. A child that itself enters DPMI allocates
    /// its own DpmiState (independent of parent's, dropped on child exit).
    pub dpmi: Option<alloc::boxed::Box<dpmi::DpmiState>>,
    /// Parent's PM interrupt-vector table, suspended alongside dpmi so the
    /// child sees the default (reflect-to-RM) stubs for every vector. The
    /// child may install its own hooks (e.g. it enters DPMI itself) and those
    /// get dropped here on return; parent's hooks are reinstated by
    /// `exec_return`.
    pub pm_vectors: [(u16, u32); 256],
    /// Parent's LDT + alloc bitmap. Swapped out on EXEC so the child starts
    /// with a clean (kernel-slots-only) LDT and can't observe or clobber
    /// parent's dynamic selector allocations. Swapping the box is cheap; only
    /// the fresh child-LDT allocation happens in the EXEC fast path.
    pub ldt: alloc::boxed::Box<[u64; dpmi::LDT_ENTRIES]>,
    pub ldt_alloc: [u32; dpmi::LDT_ENTRIES / 32],
    pub pm_rm_vector_shadow: [(u16, u16, u16); 256],
    /// Parent's PMDOS routing flag, suspended alongside dpmi/pm_vectors so
    /// the child runs with the default reflect-to-RM INT 21 path.
    pub pm_dos: bool,
    /// Parent's complete locked-stack chain, including host continuations.
    /// The child starts with an independent empty chain.
    pub locked_stack: mode_transitions::LockedStackState,
    /// Parent was running in PM at EXEC time. The child is always VM86;
    /// `exec_return` uses this to flip `VM_FLAG` back so the dispatch tail
    /// runs the PM iret-frame pop instead of the VM86 one.
    pub pm_mode: bool,
    pub prev: Option<alloc::boxed::Box<ExecParent>>,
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
        let limit = mode_transitions::seg_limit(&dos.ldt[..], seg);
        if off > limit {
            // Offset past the segment limit — a #GP on real silicon. Surface it
            // (hard #GP delivery is a follow-up; today the access proceeds and
            // an unmapped linear still faults via #PF).
            dos_trace!("[DOS] sel {:04X}:{:X} past limit {:X}", seg, off, limit);
        }
        mode_transitions::seg_base(&dos.ldt[..], seg).wrapping_add(off)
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
        mode_transitions::ROM_SEL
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
    if mode != crate::UserMode::VM86 && cs == mode_transitions::DPMI_CODE_SEL {
        if ip != 0x0801 && ip != 0x0805 {
            return Some(0x31);
        }
    }
    match rom_trap_kind(mode, cs, ip) {
        Some(RomTrap::Vec(v)) => Some(u32::from(v)),
        Some(RomTrap::Ctrl(slot)) => match slot {
            dos::ControlSlot::PmdosInt10 => Some(0x10),
            dos::ControlSlot::PmdosInt21 => Some(0x21),
            dos::ControlSlot::PmdosInt33 => Some(0x33),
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
        (UserMode::VM86, RomTrap::Ctrl(slot)) => dos::rm_ctrl_dispatch(machine, bios_display, kt, dos, regs, slot),
        (_, RomTrap::Vec(_))                  => mode_transitions::vector_stub_reflect(machine, dos, regs),
        (_, RomTrap::Ctrl(slot))              => dpmi::pm_stub_dispatch(machine, bios_display, kt, dos, regs, slot),
    }
}

pub fn syscall<A: crate::Core>(
    machine: &mut A,
    _bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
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

/// Page-fault hook for the planar VGA trap: when a guest unchained-graphics
/// access to the VGA window faults, finish operations declined by the resident
/// handler (for example, a string destination requiring COW). TCG and Voodoo
/// use the same decoder here for every intercepted memory access.
/// Returns true if handled (resume), false → real SEGV.
pub fn try_vga_fault<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs, addr: u32) -> bool {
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
        else if cs & 4 != 0 { mode_transitions::seg_limit(&dos.ldt[..], cs) }
        else { u32::MAX };
    let Some(dev) = dos.pc.vga.emulated_mut() else { return false };
    let Some(state) = dev.state.legacy_mut() else { return false };
    machine::mmio::planar_fault(machine, regs, state, &segments, limit, def32, addr)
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
        else if sel & 4 != 0 { mode_transitions::seg_base(&dos.ldt[..], sel) }
        else { A::seg_base(sel) }
    });
    let def32 = !vm86 && if cs & 4 != 0 {
        mode_transitions::seg_is_32(&dos.ldt[..], cs)
    } else { A::seg_is_32(cs) };
    (segments, def32)
}

fn set_tf_source<A: crate::Core>(dos: &mut thread::DosState<A>, source: u8, on: bool) {
    if on { dos.tf_sources |= source; } else { dos.tf_sources &= !source; }
}

pub(crate) fn prepare_user_tf<A: crate::Core>(
    machine: &mut A,
    dos: &thread::DosState<A>,
    regs: &mut Regs,
) {
    let forced = effective_tf_sources(dos, regs) != 0;
    regs.set_forced_tf(forced);
    regs.project_tf();
    if dos.dpmi.is_some() {
        let strip = u8::from(forced && !regs.user_tf());
        if machine.read::<u8>(0x0D01) != strip {
            machine.write::<u8>(0x0D01, strip);
        }
    }
}

fn effective_tf_sources<A: crate::Core>(dos: &thread::DosState<A>, regs: &Regs) -> u8 {
    if regs.mode() == crate::UserMode::VM86
        && !dos.dpmi.as_ref().is_some_and(|d| d.vif.is_carrier_trap(regs))
    {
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
    let vif = dos.dpmi.as_ref().is_some_and(|d| {
        d.vif.is_carrier_trap(regs)
            || (regs.mode() != crate::UserMode::VM86 && d.vif.owns_db())
    });
    if actual && vif {
        dos.tf_sources |= TF_LEARNING;
    }
    if !regs.forced_tf() && !(actual && vif) {
        regs.set_user_tf(actual);
    }
    regs.set_forced_tf(false);
    regs.project_tf();
}

fn refresh_learning_tf<A: crate::Core>(dos: &mut thread::DosState<A>) {
    let learning = dos.dpmi.as_ref().is_some_and(|d| d.vif.is_learning());
    set_tf_source(dos, TF_LEARNING, learning);
}

/// Continue a VIF trace at the current IP. Besides real #DBs, this is needed
/// after an instruction was completed by the fault monitor: fault-emulated I/O
/// advances IP but does not retire, so the CPU cannot generate the #DB that TF
/// would normally produce. Looking at the successor here prevents a following
/// POPF/IRET from silently clearing TF and stranding VIF off.
fn continue_vif<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
) -> thread::KernelAction {
    loop {
        let result = dos.dpmi.as_mut().filter(|d| {
            d.vif.owns_db() || d.vif.is_carrier_trap(regs)
        })
            .map(|d| d.vif.on_db(machine, regs));
        refresh_learning_tf(dos);
        regs.project_tf();
        match result {
            Some(dpmi::DbResult::Event(ev)) => {
                let action = handle_event(machine, &mut *bios_display, kt, dos, regs, ev);
                if !matches!(action, thread::KernelAction::Done)
                    || !dos.dpmi.as_ref().is_some_and(|d| d.vif.is_learning())
                {
                    return action;
                }
            }
            _ => return thread::KernelAction::Done,
        }
    }
}

/// Dispatch the #DB produced by one retired instruction to every TF source
/// that was active for that instruction.
fn handle_debug_trap<A: crate::Core>(
    machine: &mut A,
    bios_display: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    dos: &mut thread::DosState<A>,
    regs: &mut Regs,
    sources: u8,
) -> thread::KernelAction {
    if sources & TF_DELAY != 0
        && dos.pc.audio.lock().sb.complete_probe_step().is_some_and(|done| done)
    {
        set_tf_source(dos, TF_DELAY, false);
    }

    let mut action = thread::KernelAction::Done;
    if sources & TF_LEARNING != 0 {
        action = continue_vif(machine, bios_display, kt, dos, regs);
        if !matches!(action, thread::KernelAction::Done) {
            regs.project_tf();
            return action;
        }
    }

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
        } else if dos.dpmi.is_some() {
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
    // A completed RM call may restore a learning caller. Inspect its next
    // instruction now, before a native POPF/IRET can retire without repair.
    let sources = sources | if regs.mode() != crate::UserMode::VM86
        && dos.dpmi.as_ref().is_some_and(|d| d.vif.is_learning()) {
        TF_LEARNING
    } else { 0 };
    let sources = (sources & effective_tf_sources(dos, regs))
        | if regs.user_tf() { sources & TF_USER } else { 0 };
    if emulated && sources != 0 {
        let debug = handle_debug_trap(machine, bios_display, kt, dos, regs, sources);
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
        // Virtual IF: arch reflected a PM CLI/STI (window toggle) or a #DB
        // inside a window; the policy + per-space map live here (dpmi::vif).
        KE::VifWindow { entry_ip, vif_was_on } => {
            // vIOPL=1 is the spec-strict mode, and is also forced while a PM
            // hardware interrupt handler runs. Do not let the handler's own
            // CLI/STI pairs replace the interrupted client's active repair
            // window: the tagged POPF/IRET after IRET still owns the next #DB.
            // vIOPL=2 learns/caches exits; vIOPL=3 always single-steps them.
            let viopl = (regs.flags32() & eflags::IOPL_MASK) >> eflags::IOPL_SHIFT;
            let in_hw_irq = IN_HW_IRQ_CONTEXT.load(core::sync::atomic::Ordering::Relaxed);
            if viopl >= 2 && !in_hw_irq && let Some(dpmi) = dos.dpmi.as_mut() {
                let vif_now = regs.flags32() & eflags::VIF_FLAG != 0;
                if vif_was_on && !vif_now {
                    dpmi.vif.on_cli(machine, regs, entry_ip, viopl == 3);
                } else if !vif_was_on && vif_now {
                    dpmi.vif.on_sti(regs);
                }
            }
            refresh_learning_tf(dos);
            regs.project_tf();
            thread::KernelAction::Done
        }
        KE::DebugTrap => {
            let sources = active_tf_sources(dos, regs);
            handle_debug_trap(machine, bios_display, kt, dos, regs, sources)
        }
        KE::EmulatedStep { user_was } => {
            let sources = effective_tf_sources(dos, regs) | if user_was { TF_USER } else { 0 };
            handle_debug_trap(machine, bios_display, kt, dos, regs, sources)
        }
        // Cooperative focus: HLT means "park me until an IRQ arrives". It
        // must NOT yield/schedule — that would hand focus to the next Ready
        // thread on the very first idle cycle, defeating task switching. The Phase 1
        // drain re-runs raise_pending each iteration, so any pending IRQ
        // gets injected on the next round.
        KE::Hlt => {
            let resume_ip = dos::ROM_HLT_OFF as u32 + 1;
            let resume_cs = if is_vm86 {
                dos::ROM_SEG
            } else {
                mode_transitions::ROM_SEL
            };
            let at_resume_hlt = !dos.suspended_calls.is_empty()
                && regs.code_seg() == resume_cs
                && regs.ip32() == resume_ip;
            if at_resume_hlt {
                dos::poll_suspended_call(machine, kt, dos, regs)
            } else {
                thread::KernelAction::Done
            }
        }
        KE::SoftInt(n) => {
            if n == 3 {
                let cs = if is_vm86 { machine::vm86_cs(regs) } else { regs.code_seg() };
                let ip = if is_vm86 { machine::vm86_ip(regs) as u32 } else { regs.ip32() };
                if !is_vm86 && cs == mode_transitions::DPMI_CODE_SEL {
                    if ip == 0x0801 {
                        // Non-0x31 vector fallback from `dpmi_vec_fallback` (`0x0800`):
                        // `[SS:SP]` holds 4-byte vector + caller's 12-byte 32-bit IRET frame.
                        let vec = crate::kernel::user_int::pop_dpmi_vec_fallback(machine, &dos.ldt[..], regs);
                        return mode_transitions::deliver_pm_int(machine, dos, regs, vec);
                    }
                    if ip == 0x0805 {
                        // Chainable default handler fallback from `dpmi_chain_fallback` (`0x0804`):
                        // `[SS:SP]` holds 4-byte vector on top of a `client_use32`-sized IRET frame.
                        let vec = crate::kernel::user_int::pop_dpmi_chain_fallback(machine, &dos.ldt[..], regs);
                        if vec == 0x21 && dos.pm_dos {
                            return dos::pmdos_int21_handler(machine, bios_display, kt, dos, regs);
                        }
                        return mode_transitions::reflect_chained_default_int(machine, dos, regs, vec);
                    }
                    // Fallback `0xCC` from Ring-3 Rust `dpmi_host` -> kernel `dpmi_api`.
                    return syscall(machine, bios_display, kt, dos, regs);
                }
                if let Some(trap) = rom_trap_kind(regs.mode(), cs, ip) {
                    return dispatch_rom_trap(machine, bios_display, kt, dos, regs, trap);
                }
            }
            if n == 0x31 {
                if !is_vm86 && dos.dpmi.as_ref().is_some_and(|d| d.client_use32) {
                    mode_transitions::enter_dpmi_host_int(machine, dos, regs, 0x31)
                } else {
                    // PM16 DPMI API or synthetic COMMAND.COM INT 31h (VM86).
                    syscall(machine, bios_display, kt, dos, regs)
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
                    debug_assert!(dos.dpmi.is_some(),
                        "PM SoftInt({:#x}) without an active DPMI session", n);
                    mode_transitions::deliver_pm_int(machine, dos, regs, n)
                }
            }
        }
        KE::In { port, size } => {
            machine::handle_in_event(machine, bios_display, &mut dos.pc, regs, port, size.bytes());
            thread::KernelAction::Done
        }
        KE::Out { port, size } => {
            machine::handle_out_event(machine, bios_display, &mut dos.pc, regs, port, size.bytes());
            if let Some(delay) = dos.pc.sb_probe_delay.take() {
                set_tf_source(dos, TF_DELAY, delay);
            }
            regs.project_tf();
            thread::KernelAction::Done
        }
        KE::Ins { size, rep, addr32 } => {
            machine::handle_ins_event(machine, bios_display, &mut dos.pc, regs, size.bytes(), rep, addr32);
            thread::KernelAction::Done
        }
        KE::Outs { size, rep, addr32 } => {
            machine::handle_outs_event(machine, bios_display, &mut dos.pc, regs, size.bytes(), rep, addr32);
            if let Some(delay) = dos.pc.sb_probe_delay.take() {
                set_tf_source(dos, TF_DELAY, delay);
            }
            regs.project_tf();
            thread::KernelAction::Done
        }
        KE::Exception(n) => {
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
                return handle_debug_trap(machine, bios_display, kt, dos, regs, sources);
            }

            // NT is RetroOS's in-band provenance marker for a VIF TF carrier.
            // If TF's one-instruction delay encounters IRET, x86 consults the
            // zero TSS backlink first and raises #TS(0). Complete the carrier,
            // then emulate that same IRET with NT clear so its own IF image is
            // applied through the ordinary monitor path.
            if n == 10 && regs.err_code == 0
                && regs.flags32() & eflags::NT_FLAG != 0
                && let Some(dpmi) = dos.dpmi.as_mut()
            {
                dpmi.vif.finish_carrier(regs);
                refresh_learning_tf(dos);
                regs.project_tf();
                return match machine.monitor(regs) {
                    arch_abi::monitor::MonitorResult::Resume => thread::KernelAction::Done,
                    arch_abi::monitor::MonitorResult::Event(event) => {
                        handle_event(machine, bios_display, kt, dos, regs, event)
                    }
                };
            }

            // DPMI dispatch selects the PM exception handler or the RM
            // handler/IVT according to the mode where the fault occurred.
            if dos.dpmi.is_some() {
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
                machine.copy_from(lin as u64, &mut bytes);
                let ss_lin = if is_vm86 {
                    ((regs.stack_seg() as u32) << 4).wrapping_add(regs.sp32() & 0xFFFF)
                } else {
                    A::seg_base(regs.stack_seg()).wrapping_add(regs.sp32())
                };
                let s0 = machine.read::<u16>(ss_lin as u64);
                let s1 = machine.read::<u16>((ss_lin.wrapping_add(2)) as u64);
                let s2 = machine.read::<u16>((ss_lin.wrapping_add(4)) as u64);
                let s3 = machine.read::<u16>((ss_lin.wrapping_add(6)) as u64);
                let s4 = machine.read::<u16>((ss_lin.wrapping_add(8)) as u64);
                let s5 = machine.read::<u16>((ss_lin.wrapping_add(10)) as u64);
                let liq = mode_transitions::last_irq();
                crate::compact_println!("DOS: CPU exception {} at CS:EIP={:04x}:{:#x} ss:sp={:04x}:{:08x} psp={:04x} (vm86={}) bytes={:02x?} stack={:04x} {:04x} {:04x} {:04x} {:04x} {:04x} last_irq=vec{:02x} target={:04x}:{:08x} from cs:ip={:04x}:{:08x} ss:sp={:04x}:{:08x}",
                    n, regs.code_seg(), regs.ip32(),
                    regs.stack_seg(), regs.sp32(),
                    dos.current_psp,
                is_vm86, &bytes[..],
                    s0, s1, s2, s3, s4, s5,
                    liq.0, liq.1, liq.2, liq.3, liq.4, liq.5, liq.6);
                // DOS termination type 02h (critical error) | low byte = vector.
                // exit_thread copies this verbatim into parent's
                // last_child_exit_status, where AH=4Dh exposes it.
                thread::KernelAction::Exit(0x0200 | (n as i32 & 0xFF))
            }
        }
        KE::Fault => {
            if is_vm86 {
                let lin = (regs.code_seg() as u32) * 16 + regs.ip32() as u16 as u32;
                let mut bytes = [0u8; 8];
                machine.copy_from(lin as u64, &mut bytes);
                // A plain `push ds` etc. cannot #GP in genuine VM86, so
                // SS:SP/flags and the last reflected IRQ help explain the
                // fault. Terminate this DOS process, not the whole kernel.
                let liq = mode_transitions::last_irq();
                crate::compact_println!("VM86 #GP state: ss:sp={:04x}:{:08x} flags={:#x} vm={} last_irq=vec{:02x} handler={:04x}:{:04x} delivered_at cs:ip={:04x}:{:08x} ss:sp={:04x}:{:08x}",
                    regs.stack_seg(), regs.sp32(), regs.flags32(),
                    regs.mode() == crate::UserMode::VM86,
                    liq.0, liq.1, liq.2 as u16, liq.3, liq.4, liq.5, liq.6);
                crate::compact_println!("VM86: unhandled opcode at {:04x}:{:04x} (lin={:#x}) bytes=[{:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}]",
                    regs.code_seg(), regs.ip32() as u16, lin,
                    bytes[0], bytes[1], bytes[2], bytes[3],
                    bytes[4], bytes[5], bytes[6], bytes[7]);
                thread::KernelAction::Exit(0x0200 | 13) // #GP
            } else if dos.dpmi.is_some() {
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
        pc.audio.lock().gus.reset(machine, &mut pc.vpic);
        pc.audio.lock().mpu.reset();
        pc.audio.lock().spk.reset();
    }
    // Construct directly in the personality's final storage. Keeping a
    // `new_state: DosState` local makes rustc reserve another ~16 KiB copy on
    // the kernel stack for the whole duration of this already-deep EXEC path;
    // a child launched by DN can then cross the 64 KiB stack guard. Do the
    // small post-construction DFS initialization after installation instead.
    current.personality = thread::Personality::Dos(DosState::new_boxed(machine, vga));
    // `regs` (the thread's vcpu) and `dos_state` (its DOS personality) are
    // disjoint fields of `current`, so borrow them directly rather than via
    // `dos_mut()` — the loaders need both at once.
    let regs = &mut current.kernel.vcpu;
    let dos_state = match &mut current.personality {
        thread::Personality::Dos(d) => d,
        _ => unreachable!("just set Dos personality"),
    };
    dos_state.tsr_session = policy.tsr_session;
    dos_state.cpu_limit_override = policy.cpu_percent;
    dos_state.pc.vga.initialize_active_address_space(machine);
    dpmi::install_kernel_ldt_slots(machine, dos_state);
    dos_state.dfs.init_from_vfs(&parent_cwd);
    dos_reset_blocks(machine, dos_state, regs, dos::heap_start());

    // Parent: env snapshot with sys's PSP as the segment, since the actual
    // parent is not in this address space (or doesn't exist, e.g. boot).
    let parent_env_data = crate::kernel::text::Encoding::oem().encode(
        &alloc::string::String::from_utf8_lossy(&parent_env_data), b'?').0;
    let cmdtail = crate::kernel::text::Encoding::oem().encode(
        &alloc::string::String::from_utf8_lossy(&cmdtail), b'?').0;
    let parent = dos::boot_parent_with_env(&parent_env_data);
    let loaded = if is_exe && dos::is_mz_exe(&data) {
        dos::load_exe(machine, regs, dos_state, &parent, &data, dos_name).expect("Invalid MZ EXE")
    } else {
        dos::load_com(machine, regs, dos_state, &parent, &data, dos_name)
    };
    crate::compact_dbg_println!("exec_dos_into tid={} psp_seg={:04X} cmdtail.len={} cmdtail={:?}",
        tid, loaded.psp_seg, cmdtail.len(),
        core::str::from_utf8(&cmdtail).unwrap_or("<non-utf8>"));
    dos::Psp::set_cmdline(machine, loaded.psp_seg, &cmdtail);

    let psp_seg = loaded.psp_seg;
    let cs = loaded.cs; let ip = loaded.ip; let ss = loaded.ss; let sp = loaded.sp;

    init_process_thread_vm86_state(machine, current, psp_seg, cs, ip, ss, sp);
    // Virtual IOPL passed in by the exec caller: COMMAND.COM reads the `iopl3`
    // flag from RETROOS.INI [launch] and passes 3 via SYNTH_FORK_EXEC; every other caller
    // passes 1 (spec-conforming). The DOS dispatcher does not look up launch entries itself.
    // The real run IOPL is pinned to 1 at the arch exit; this is the virtual
    // level the PM gate reads.
    let viopl = policy.viopl;
    xms::set_report_limit(current.dos_mut(), policy.xms32k);
    let f = &mut current.kernel.vcpu.regs.frame.rflags;
    *f = (*f & !u64::from(eflags::IOPL_MASK)) | ((viopl as u64) << eflags::IOPL_SHIFT);
    current.kernel.vcpu.regs.set_pvi_policy(viopl == 1);
    let dos_state = current.dos_mut();
    let dta = (psp_seg as u32) * 16 + 0x80;
    dos_state.dta = dta;
    machine.write::<u32>(dos_abi::DLL_DTA_ADDR as u64, dta);
    // Bind this thread's DOS CPU state (LDT/TLS/IOPB) into the hardware now.
    // An in-place execve has no context switch, so `on_resume` — which the boot
    // path's `run_init_program` calls — wouldn't otherwise fire, leaving the
    // CPU's LDTR on the *parent's* LDT. When the parent was a Linux process its
    // LDT[7] is a TLS data segment, not the DOS PM-stub code selector, so the
    // first DOS protected-mode transition (cs=0x3f) #GPs. (Repro: stress.elf —
    // a Linux process forks then execve's a DOS .COM.)
    current.dos_mut().on_resume(machine);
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

/// Helper: write CPU state for a freshly loaded VM86 program. Caller has
/// already populated `current.personality` and run the loader.
fn init_process_thread_vm86_state<A: crate::Core>(_machine: &mut A, thread: &mut thread::Thread<A>, psp_seg: u16, cs: u16, ip: u16, ss: u16, sp: u16) {
    use machine::IOPL_DEFAULT;
    let state = &mut thread.kernel.vcpu.regs;
    *state = Regs::empty();
    state.ds = psp_seg as u64;
    state.es = psp_seg as u64;
    state.fs = 0;
    state.gs = 0;
    state.frame = crate::Frame64 {
        rip: ip as u64,
        cs: cs as u64,
        // Seed the virtual IOPL here at process start; the real run IOPL is
        // pinned to 1 at the arch exit. VM + virtual-IF on + canonical IF
        // pinned to 1, all via the single construction helper.
        rflags: machine::vm86_entry_flags(IOPL_DEFAULT) as u64,
        rsp: sp as u64,
        ss: ss as u64,
    };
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
        pc.audio.lock().gus.reset(machine, &mut pc.vpic);
        pc.audio.lock().mpu.reset();
        pc.audio.lock().spk.reset();
    }
    let vga = DosVideo::Vga(EmulatedVga::initial_mode3());
    t.personality = thread::Personality::Dos(DosState::new_boxed(machine, vga));
    let loaded = {
        // `regs` and `dos_state` are disjoint fields of `t`; borrow directly.
        let regs = &mut t.kernel.vcpu;
        let dos_state = match &mut t.personality {
            thread::Personality::Dos(d) => d,
            _ => unreachable!("just set Dos personality"),
        };
        dos_state.pc.vga.initialize_active_address_space(machine);
        dpmi::install_kernel_ldt_slots(machine, dos_state);
        dos_state.dfs.init_from_vfs(&cwd);
        dos_reset_blocks(machine, dos_state, regs, dos::heap_start());

        let parent = dos::boot_parent_with_env(&env);
        if dos::is_mz_exe(&buf) {
            dos::load_exe(machine, regs, dos_state, &parent, &buf, dos_name).expect("load_exe failed")
        } else {
            dos::load_com(machine, regs, dos_state, &parent, &buf, dos_name)
        }
    };

    let psp_seg = loaded.psp_seg;
    let cs = loaded.cs; let ip = loaded.ip; let ss = loaded.ss; let sp = loaded.sp;

    init_process_thread_vm86_state(machine, t, psp_seg, cs, ip, ss, sp);
    // Direct launches (--cmd, boot init) bypass COMMAND.COM, so no RETROOS.INI [launch]
    // policy applies — seed `IfMode::Repair` (vIOPL=2) rather than the strict
    // conforming default. The launcher cannot know whether the program is a
    // non-conforming DPMI client (DOOM re-enables IF via POPF and HANGS at
    // vIOPL=1), and Repair honors it for the price of a few #DB per second.
    // Programs launched through the shell get the per-program LOADFIX policy,
    // which can name `iopl3` to fall back to the always-correct stepping path.
    {
        let f = &mut t.kernel.vcpu.regs.frame.rflags;
        *f = (*f & !(eflags::IOPL_MASK as u64)) | (2u64 << eflags::IOPL_SHIFT);
    }
    t.kernel.vcpu.regs.set_pvi_policy(false);
    let dta = (psp_seg as u32) * 16 + 0x80;
    t.dos_mut().dta = dta;
    machine.write::<u32>(dos_abi::DLL_DTA_ADDR as u64, dta);

    let (col, row) = lib::term::term().cursor_pos();
    {
        let _regs = &mut t.kernel.vcpu;
        dos::Psp::set_cmdline(machine, loaded.psp_seg, &cmdline_tail);
        Bda::set_page0_cursor(machine, col as u8, row as u8);
    }
    // (The event loop seeds its live vcpu from this thread's saved state, so no
    // separate "set current vcpu" is needed here.)
    // Initial thread never goes through a context switch, so load LDTR
    // directly here. Subsequent threads pick this up via `on_resume` in the
    // event-loop switch path.
    t.dos_mut().on_resume(machine);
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

/// Map an absolute DOS path to its VFS form while permitting the final path
/// component not to exist yet. File-creation APIs use this variant; parent
/// directories must still resolve normally.
pub fn dos_abs_to_vfs_create(dos_abs: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec![0u8; crate::kernel::vfs::PATH_KEY_MAX];
    dfs::DfsState::to_vfs_create(dos_abs, &mut out)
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
    let psp_seg = dos.current_psp;
    let env_seg = match dos.dpmi.as_ref() {
        Some(dpmi) if dpmi.env_ldt_idx != 0 && dpmi.saved_rm_psp == psp_seg => {
            dpmi.saved_rm_env
        }
        _ => dos::Psp::env_seg(machine, psp_seg),
    };
    snapshot_env(machine, env_seg)
}

/// F12 / panic dump: print DPMI LDT entries and PM stack/code bytes.
/// No-op when the thread isn't a DPMI client.
/// Dump the zero-perturbation virtual-IF chain ring (F12 state key).
pub fn dump_if_ring() {
    mode_transitions::dump_if_ring();
}

/// Virtual-IF activity for the focused DPMI client: windows opened, predicted
/// exits, post-tag debug traps, and instructions stepped while learning.
pub(in crate::kernel) fn vif_stats<A: crate::Core>(dos: &DosState<A>) -> Option<(u32, u32, u32, u32)> {
    dos.dpmi.as_ref().map(|dpmi| {
        let [windows, predicted, debug_traps, steps] = dpmi.vif.stats;
        (windows, predicted, debug_traps, steps)
    })
}

pub(in crate::kernel) fn vif_profile_site<A: crate::Core>(dos: &DosState<A>) -> Option<u32> {
    dos.dpmi.as_ref().and_then(|dpmi| dpmi.vif.active_site())
}

/// Dump the zero-perturbation GUS port-access ring (F12 state key). Pairs with
/// `dump_if_ring` to diagnose a wedged/storming GUS ISR: shows the exact
/// register cycle the handler loops on, tagged with `irq=1` for ISR-context.
pub fn dump_gus_ring() {
    machine::vgus::dump_gus_ring();
}

pub fn dump_dpmi_state<A: crate::Core>(machine: &mut A, dos: &thread::DosState<A>, regs: &Regs) {
    let Some(dpmi) = dos.dpmi.as_ref() else { return };
    crate::compact_dbg_println!("[DBG] VIF windows={} predicted={} traps={} steps={} active={:08x}",
        dpmi.vif.stats[0], dpmi.vif.stats[1], dpmi.vif.stats[2], dpmi.vif.stats[3],
        dpmi.vif.active_site().unwrap_or(0));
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
    let cs_base = mode_transitions::seg_base(&dos.ldt[..], regs.code_seg());
    let ss_base = mode_transitions::seg_base(&dos.ldt[..], regs.stack_seg());
    let cs_32 = mode_transitions::seg_is_32(&dos.ldt[..], regs.code_seg());
    let ip_lin = cs_base.wrapping_add(if cs_32 { regs.ip32() } else { regs.ip32() & 0xFFFF });
    let sp_lin = ss_base.wrapping_add(regs.sp32());
    let _ = machine;
    crate::compact_dbg_println!("[DBG] code @{:08x} stack @{:08x}", ip_lin, sp_lin);
}

/// Queue an arch IRQ into this thread's virtual PIC.
pub fn queue_irq<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>, regs: &mut Regs, irq: crate::Irq) {
    machine::queue_irq(machine, &mut dos.pc, regs, irq);
}

/// Advance the virtual PIT/RTC to `now_ns` and raise IRQ0/IRQ8 when periods
/// elapsed. The physical IRQ0 wakeup supplies cadence, not elapsed units.
pub fn advance_timers<A: crate::Core>(dos: &mut thread::DosState<A>, now_ns: u64) {
    machine::advance_timers(&mut dos.pc, now_ns);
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
    // Recompute VIP from the DOS PIC at this delivery boundary. Deferred
    // continuations and callbacks must not inherit a stale pending indication.
    regs.clear_flag32(eflags::VIP_FLAG);
    // The host tick only wakes the event loop. A guest-programmed one-shot
    // may expire between ticks, including while an I/O handler runs. Latch
    // that edge before deciding which interrupt the next guest entry sees.
    machine::pit_io(&mut dos.pc.vpit, &mut dos.pc.vpic, machine.now(), |_| ());
    dos.ipx.poll(machine);
    // Keep timer/keyboard delivery from spending the DSP delay inside an IRQ
    // handler. The short step sequence models time passing in the interrupted
    // program, where probe drivers perform their result-byte bookkeeping.
    // OUT/OUTS records this guest-owned delay; its final single-step clears
    // it. Reading mixer state here would either block or defer unrelated
    // timer IRQs whenever the worker owns the audio devices.
    if dos.tf_sources & TF_DELAY != 0 {
        return;
    }
    // Never inject while the guest sits on the resume-continuation park —
    // the one-instruction window where a handler's IRET has landed on the
    // stub but its CD 31 hasn't yet trapped back for the unwind. A real DPMI
    // host runs its unwind machinery with interrupts disabled, so an IRQ can
    // never land there; our park is guest-visible code, so without this
    // guard a timer tick delivered exactly there re-nests a fresh excursion
    // at every unwind step. Where ticks outpace the unwind (the interpreted
    // backend), the depth only ever grows — Duke3D's demo loop died with
    // DOS/4GW error 2002 "transfer stack overflow on interrupt 08h at
    // 3F:0504" (= SPECIAL_STUB_SEL:SLOT_RESUME_CONTINUATION) exactly this
    // way. Only this slot is deferred: every other stub trap is a legitimate
    // delivery point, and deferring them all starves delivery outright on
    // the interp (post-execute boundaries during INT-21h-heavy phases are
    // always at some stub). The vPIC retains the request; delivery
    // happens at the next boundary, once the unwind has resumed real code.
    let resume_park_ip = ControlSlot::ResumeContinuation.offset() as u32;
    let at_resume_park = if regs.mode() == crate::UserMode::VM86 {
        regs.code_seg() == dos::ROM_SEG && regs.ip32() == resume_park_ip
    } else {
        regs.code_seg() == mode_transitions::ROM_SEL
            && regs.ip32() == resume_park_ip
    };
    if at_resume_park {
        return;
    }
    // Mouse-callback dispatch (INT 33h AX=000Ch / Function 12), not a
    // hardware IRQ12/INT 74h delivery. Microsoft documents Function 12 as a
    // FAR subroutine callback and says the mouse driver protects it from
    // reentry: the subroutine is not called again until it terminates.
    //
    // We therefore deliver only from an interruptible guest point (IF=1),
    // but keep IF as-is for the callback itself; `cb_in_flight` provides the
    // specified mouse-driver reentrancy guard. `deliver_mouse_callback` clears
    // `pending_cond` for this invocation and sets `cb_in_flight`.
    let mouse = &dos.pc.mouse;
    let mouse_ready = regs.frame.rflags & (eflags::VIF_FLAG as u64) != 0
        && !mouse.cb_in_flight
        && mouse.cb_mask & mouse.pending_cond != 0;
    if ipx::deliver_callback(machine, dos, regs) {
        // IPX ESRs share the normal real-mode continuation machinery.
    } else if mouse_ready {
        dos::deliver_mouse_callback(machine, dos, regs);
    } else if let Some(vec) = machine::pick_pending_vec(&mut dos.pc, regs) {
        IN_HW_IRQ_CONTEXT.store(true, core::sync::atomic::Ordering::Relaxed);
        mode_transitions::deliver_pm_irq(machine, dos, regs, vec);
    }

}

// ── Block-allocator helpers used by INT 21h handlers in `dos.rs` ────────
//
// Convention (matches real DOS):
//   - Each block in `dos.dos_blocks` records its data segment, data
//     paragraph count, and owning PSP. A 1-paragraph MCB header lives at
//     `block.seg - 1`.
//   - Total conventional consumption per allocation is `paras + 1`.
//   - `heap_base_seg` is the seg of the *first MCB* in the chain (i.e.,
//     the first paragraph available for the chain — everything below is
//     occupied by the program block, env, system structures).
//   - The chain extends from `heap_base_seg` up to 0xA000, walkable by
//     reading [mcb_seg]: sig + owner + paras, then advancing to
//     `mcb_seg + 1 + paras` for the next MCB.
//
// `dos_blocks`, kept in ascending `seg` order, is the source of truth. Guest writes to MCB memory are
// ignored; every alloc/free/resize/reset re-emits the chain via
// `sync_mcb_chain`. This keeps the kernel safe from buggy or hostile
// guests that scribble on MCB memory while still presenting a
// consistent chain to programs that walk it (extender stubs, MEM-style
// utilities, TSR detectors).

/// Mirror `dos.dos_blocks` out as a real DOS Memory Control Block chain
/// in VM86 memory. Free MCBs are synthesized in the gaps so the chain
/// walks contiguously from `heap_base_seg` up to 0xA000.
fn sync_mcb_chain<A: crate::Core>(machine: &mut A, dos: &DosState<A>, _regs: &mut Regs) {
    // Update the LOL-1 first-MCB pointer. AH=52h returns ES:BX = LOL, and
    // programs (DOS/4G stubs, MEM utilities) read [LOL - 2] = first MCB
    // segment to walk the chain head.
    dos::set_first_mcb_seg(machine, dos.heap_base_seg);

    let mut entries: alloc::vec::Vec<(u16, u16, u16)> = alloc::vec::Vec::new();

    let mut walk = dos.heap_base_seg;
    for block in &dos.dos_blocks {
        let block_mcb = block.seg.saturating_sub(1);
        if block_mcb > walk {
            // Free MCB at walk; data [walk+1, block_mcb), paras=block_mcb-walk-1.
            let paras = block_mcb - walk - 1;
            entries.push((walk, 0, paras));
        }
        // Owned MCB at block_mcb (= block.seg - 1).
        entries.push((block_mcb, block.owner, block.paras));
        walk = block.seg.saturating_add(block.paras);
    }
    if walk < 0xA000 {
        let paras = 0xA000u16 - walk - 1;
        entries.push((walk, 0, paras));
    }

    let last_idx = entries.len();
    for (i, &(mcb_seg, ow, paras)) in entries.iter().enumerate() {
        let sig = if i + 1 == last_idx { b'Z' } else { b'M' };
        let addr = (mcb_seg as u32) << 4;
        machine.write::<u8>(addr as u64, sig);
        machine.write::<u16>((addr as usize + 1) as u64, ow);
        machine.write::<u16>((addr as usize + 3) as u64, paras);
        // Bytes 5..15 are not structural chain fields. In particular, do not
        // clear them while splitting a block: a caller may have its INT 21h
        // return frame in the paragraph that becomes the new free MCB. DOS
        // updates the MCB header in place; callers may rely on the remainder
        // of that paragraph surviving AH=4Ah.
    }
}

fn next_dos_block_limit<A: crate::Core>(dos: &DosState<A>, seg: u16, skip_seg: Option<u16>) -> u16 {
    for block in &dos.dos_blocks {
        if Some(block.seg) == skip_seg || block.seg < seg {
            continue;
        }
        return block.seg;
    }
    0xA000
}

/// `heap_seg` = first paragraph past the contiguous run of allocated blocks
/// starting at `heap_base_seg`. Used for the in-process EXEC fan-out as the
/// "where does the child's arena start" hint.
fn sync_heap_seg<A: crate::Core>(dos: &mut DosState<A>) {
    let mut first_free = dos.heap_base_seg;
    for block in &dos.dos_blocks {
        // Block's MCB sits at first_free; data at first_free+1.
        let next = first_free.saturating_add(1);
        if block.seg == next {
            first_free = block.seg.saturating_add(block.paras);
        } else if block.seg > next {
            break;
        }
    }
    dos.heap_seg = first_free.min(0xA000);
}

/// Preserve the address-order invariant shared by allocation, gap discovery,
/// and guest MCB-chain emission.
#[inline(never)]
fn insert_dos_block<A: crate::Core>(dos: &mut DosState<A>, block: DosMemBlock) {
    let mut lo = 0;
    let mut hi = dos.dos_blocks.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if dos.dos_blocks[mid].seg < block.seg {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    debug_assert!(dos.dos_blocks.get(lo).is_none_or(|next| next.seg != block.seg));
    dos.dos_blocks.insert(lo, block);
}

/// Largest free *data* paragraphs across all gaps + trailing region.
/// Each gap loses 1 paragraph to MCB overhead. Used by `load_exe` to size a
/// max-alloc child against the live (non-reset) MCB chain.
fn largest_dos_block<A: crate::Core>(dos: &DosState<A>) -> u16 {
    let mut largest_data = 0u16;
    let mut cur = dos.heap_base_seg;
    for block in &dos.dos_blocks {
        let block_mcb = block.seg.saturating_sub(1);
        if block_mcb > cur {
            let region = block_mcb - cur;
            largest_data = largest_data.max(region.saturating_sub(1));
        }
        let end = block.seg.saturating_add(block.paras);
        if end > cur {
            cur = end;
        }
    }
    if cur < 0xA000 {
        let region = 0xA000 - cur;
        largest_data = largest_data.max(region.saturating_sub(1));
    }
    largest_data
}

fn dos_reset_blocks<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, base_seg: u16) {
    dos.heap_base_seg = base_seg;
    dos.heap_seg = base_seg;
    dos.dos_blocks.clear();
    sync_mcb_chain(machine, dos, regs);
}

fn current_mcb_owner<A: crate::Core>(dos: &DosState<A>) -> u16 {
    dos.current_psp
}

fn dos_alloc_block<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, need: u16) -> Result<u16, u16> {
    // Each alloc consumes 1 MCB paragraph + `need` data paragraphs. Quirk
    // preserved from pre-MCB code: AH=48 BX=0 silently succeeds without
    // recording a block (returns the would-be data segment).
    let total = if need == 0 { 1u16 } else { need.saturating_add(1) };
    if need != 0 && total < need {
        return Err(0);
    }

    let mut cur = dos.heap_base_seg;
    let mut max_data = 0u16;
    let owner = current_mcb_owner(dos);
    let mut allocation = None;

    for block in &dos.dos_blocks {
        let block_mcb = block.seg.saturating_sub(1);
        if block_mcb > cur {
            let region = block_mcb - cur;
            if region >= total {
                allocation = Some(cur.saturating_add(1));
                break;
            }
            max_data = max_data.max(region.saturating_sub(1));
        }
        cur = block.seg.saturating_add(block.paras);
    }

    if allocation.is_none() && cur < 0xA000 {
        let region = 0xA000 - cur;
        if region >= total {
            allocation = Some(cur.saturating_add(1));
        } else {
            max_data = max_data.max(region.saturating_sub(1));
        }
    }

    let Some(data_seg) = allocation else { return Err(max_data) };
    if need != 0 {
        insert_dos_block(dos, DosMemBlock { seg: data_seg, paras: need, owner });
    }
    sync_heap_seg(dos);
    sync_mcb_chain(machine, dos, regs);
    Ok(data_seg)
}

fn dos_free_block<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, seg: u16) -> Result<(), u16> {
    if let Some(idx) = dos.dos_blocks.iter().position(|b| b.seg == seg) {
        dos.dos_blocks.remove(idx);
        sync_heap_seg(dos);
        sync_mcb_chain(machine, dos, regs);
        Ok(())
    } else {
        Err(9)
    }
}

fn dos_set_program_block_owner<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, env_seg: u16, psp_seg: u16, owner: u16) {
    for block in &mut dos.dos_blocks {
        if block.seg == env_seg || block.seg == psp_seg {
            block.owner = owner;
        }
    }
    sync_mcb_chain(machine, dos, regs);
}

fn dos_keep_resident_block<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, seg: u16, paras: u16, owner: u16) {
    let paras = paras.min(0xA000u16.saturating_sub(seg));
    if paras == 0 {
        sync_mcb_chain(machine, dos, regs);
        return;
    }

    insert_dos_block(dos, DosMemBlock { seg, paras, owner });
    sync_heap_seg(dos);
    sync_mcb_chain(machine, dos, regs);
}

fn dos_resize_block<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>, regs: &mut Regs, seg: u16, paras: u16) -> Result<(), (u16, u16)> {
    // Some DOS programs (including Volkov Commander) relocate themselves by
    // enlarging their PSP block, then split its trailing portion into a new
    // MCB themselves before calling AH=4Ah on that child. Accept only a
    // structurally valid split wholly inside a block owned by this PSP; this
    // keeps the kernel's allocation ledger authoritative while supporting
    // that DOS-compatible MCB operation.
    if !dos.dos_blocks.iter().any(|block| block.seg == seg)
        && dos.current_psp != 0
    {
        let child_mcb = seg.saturating_sub(1);
        let child_addr = (child_mcb as usize) << 4;
        let child_sig = machine.read::<u8>(child_addr as u64);
        let child_owner = machine.read::<u16>((child_addr + 1) as u64);
        let child_paras = machine.read::<u16>((child_addr + 3) as u64);
        let parent = dos.dos_blocks.iter().enumerate().find_map(|(idx, block)| {
            let end = block.seg as u32 + block.paras as u32;
            (block.owner == dos.current_psp
                && seg > block.seg.saturating_add(1)
                && seg as u32 + child_paras as u32 == end)
                .then_some((idx, *block))
        });
        if let Some((idx, parent)) = parent {
            let parent_mcb = parent.seg.saturating_sub(1);
            let parent_addr = (parent_mcb as usize) << 4;
            let parent_sig = machine.read::<u8>(parent_addr as u64);
            let parent_owner = machine.read::<u16>((parent_addr + 1) as u64);
            let parent_paras = machine.read::<u16>((parent_addr + 3) as u64);
            let left_paras = seg.saturating_sub(parent.seg).saturating_sub(1);
            let child_end = seg as u32 + child_paras as u32;
            let expected_child_sig = if child_end >= 0xA000 { b'Z' } else { b'M' };
            if parent_sig == b'M'
                && parent_owner == parent.owner
                && parent_paras == left_paras
                && child_sig == expected_child_sig
                && child_owner == parent.owner
                && child_paras != 0
            {
                dos.dos_blocks[idx].paras = left_paras;
                insert_dos_block(dos, DosMemBlock {
                    seg, paras: child_paras, owner: parent.owner,
                });
                sync_heap_seg(dos);
                sync_mcb_chain(machine, dos, regs);
            }
        }
    }

    if let Some(idx) = dos.dos_blocks.iter().position(|b| b.seg == seg) {
        // Block resize: data must end before next block's MCB (or at 0xA000
        // if no next block).
        let next_limit = next_dos_block_limit(dos, seg, Some(seg));
        let max = if next_limit < 0xA000 {
            next_limit.saturating_sub(seg).saturating_sub(1)
        } else {
            next_limit.saturating_sub(seg)
        };
        if paras <= max {
            dos.dos_blocks[idx].paras = paras;
            sync_heap_seg(dos);
            sync_mcb_chain(machine, dos, regs);
            Ok(())
        } else {
            Err((8, max))
        }
    } else {
        Err((9, 0))
    }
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
    let ip = if mode_transitions::seg_is_32(&dos.ldt[..], regs.code_seg()) {
        regs.ip32()
    } else {
        regs.ip32() & 0xffff
    };
    let mut bytes = [0u8; 12];
    machine.copy_from(cs_b.wrapping_add(ip) as u64, &mut bytes);
    let sp = if mode_transitions::seg_is_32(&dos.ldt[..], regs.stack_seg()) {
        regs.sp32()
    } else {
        regs.sp32() & 0xffff
    };
    let mut stack = [0u8; 24];
    machine.copy_from(ss_b.wrapping_add(sp) as u64, &mut stack);
    let last_irq = mode_transitions::last_irq();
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
    crate::compact_println!(
        "[#GP] stack={:02x?} last_irq=vec{:02x} target={:04x}:{:08x} from={:04x}:{:08x} ss:sp={:04x}:{:08x}",
        &stack[..], last_irq.0, last_irq.1, last_irq.2, last_irq.3,
        last_irq.4, last_irq.5, last_irq.6,
    );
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

// Win16 shares the same PM DOS state, selector decoder, handle table, and
// interrupt continuations as a 16-bit DOS extender.
pub(crate) fn new_win16<A: crate::Core>(machine: &mut A, psp: u16) -> alloc::boxed::Box<DosState<A>> {
    initialize_dos_template(machine, &mut Regs::empty());
    let mut dos = DosState::new_boxed(machine, DosVideo::Vga(EmulatedVga::initial_mode3()));
    dpmi::install_kernel_ldt_slots(machine, &mut dos);
    dos.pm_dos = true;
    let unix = crate::kernel::clock::rtc_unix_timestamp().unwrap_or(315532800);
    dos.host_clock = Some((u64::from(crate::kernel::clock::unix_to_local(unix)), machine.now()));
    dos.current_psp = psp;
    let dta = (u32::from(psp) << 4) + 0x80;
    dos.dta = dta;
    machine.write::<u32>(dos_abi::DLL_DTA_ADDR as u64, dta);
    dos::init_win16_psp(machine, psp);
    let mut regs = Regs::empty();
    dos_reset_blocks(machine, &mut dos, &mut regs, dos::heap_start());
    // The NE loader keeps its PSP and environment in these two adjacent pages.
    dos_keep_resident_block(machine, &mut dos, &mut regs, psp, 0x200, psp);
    dos
}
pub(crate) fn win16_int21<A: crate::Core>(
    machine: &mut A, bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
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
    // Direct NE calls and Wine's flat DLL adapter use their own return width.
    mode_transitions::push_iret_frame(machine, &dos.ldt[..], regs, A::seg_is_32(regs.code_seg()),
        regs.ip32(), regs.code_seg(), machine::guest_flags(regs));
    dos::pmdos_int21_handler(machine, bios, kt, dos, regs)
}
pub(crate) fn win16_resume<A: crate::Core>(
    machine: &mut A, kt: &mut thread::KernelThread<A>, dos: &mut DosState<A>, regs: &mut Regs,
) -> Option<thread::KernelAction> {
    if dos.suspended_calls.is_empty() { return None; }
    Some(dos::poll_suspended_call(machine, kt, dos, regs))
}

/// Wine's DOS-memory adapter uses the same allocation ledger as INT 21h.
pub(crate) fn win16_memory<A: crate::Core>(machine: &mut A, dos: &mut DosState<A>,
    op: u32, address: u32, bytes: u32, exact: bool) -> u32
{
    let mut regs = Regs::empty();
    if op == 0 { return 1; } // new_win16 already installed the DOS memory image.
    if op == 4 { return u32::from(largest_dos_block(dos)) * 16; }
    let paras = match bytes.checked_add(15).map(|n| n / 16).and_then(|n| u16::try_from(n).ok()) {
        Some(n) => n, None => return if op == 3 { u32::MAX } else { 0 },
    };
    if op == 1 { return dos_alloc_block(machine, dos, &mut regs, paras).map_or(0, |seg| u32::from(seg) * 16); }
    if address & 15 != 0 || address >= 0xa0000 { return if op == 3 { u32::MAX } else { 0 }; }
    let seg = (address / 16) as u16;
    if op == 2 { return dos_free_block(machine, dos, &mut regs, seg).is_ok() as u32; }
    if op == 3 {
        return match dos_resize_block(machine, dos, &mut regs, seg, paras) {
            Ok(()) => u32::from(paras) * 16,
            Err((8, max)) if !exact => dos_resize_block(machine, dos, &mut regs, seg, max)
                .map_or(u32::MAX, |_| u32::from(max) * 16),
            Err(_) => u32::MAX,
        };
    }
    0
}
