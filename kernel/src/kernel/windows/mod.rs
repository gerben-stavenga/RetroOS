//! Native Windows personality.
//!
//! PE imports resolve against Wine and RetroOS backend DLLs. Only explicit
//! private INT 83h exports enter kernel services. Windows API behavior belongs
//! in userspace; missing exports never synthesize kernel implementations.

extern crate alloc;

pub mod pe;
pub mod ne;
mod atoms;
mod memory;
mod named;
mod registry;
mod native_file;
mod session;
mod shared_data;
mod sections;
mod user_objects;
mod user_queue;
mod graphics;
mod classes;
mod console;
mod processes;
mod environment;
mod encoding;
mod threads;
mod exceptions;
mod wine_startup;

use crate::Regs;
use crate::kernel::thread;
use alloc::{vec, vec::Vec};

const DLL_BASE_FIRST: u32 = 0x1000_0000;
const STACK_TOP: u32 = 0xbff0_0000;
pub(super) const USER_LIMIT: u32 = 0xc000_0000;
// Wine places 0x800 bytes of per-thread debug storage after the TEB.
const TEB_BASE: u32 = 0x7ffd_d000;
const TEB_SIZE: usize = 8192;
// TEB scratch string used by Wine's ANSI-to-Unicode filename conversion.
const TEB_STATIC_STRING: u32 = 0xbf8;
const TEB_STATIC_BUFFER: u32 = 0xc00;
// Wine stores debug-channel options on the page following the PEB.
const PEB_BASE: u32 = 0x7ffd_9000;
const PEB_SIZE: usize = 8192;
const PROCESS_DATA: u32 = 0x7ffd_c000;
const HEAP_BASE: u32 = 0x5000_0000;

const RECENT_APIS: usize = 12;
#[derive(Clone, Copy)]
struct RecentApi {
    name: [u8; 40],
    len: u8,
}
static RECENT: spin::Mutex<([RecentApi; RECENT_APIS], usize)> =
    spin::Mutex::new(([RecentApi { name: [0; 40], len: 0 }; RECENT_APIS], 0));

fn note_api(name: &[u8]) {
    let mut slot = RecentApi { name: [0; 40], len: 0 };
    let n = name.len().min(slot.name.len());
    slot.name[..n].copy_from_slice(&name[..n]);
    slot.len = n as u8;
    let mut recent = RECENT.lock();
    let index = recent.1 % RECENT_APIS;
    recent.0[index] = slot;
    recent.1 = recent.1.wrapping_add(1);
}

/// The last Win32 gates entered, oldest first. Printed from the page-fault
/// path so a jump to a null pointer still names the calls that led there.
pub fn print_recent_apis() {
    let (recent, end) = *RECENT.lock();
    for index in end.saturating_sub(RECENT_APIS)..end {
        let slot = recent[index % RECENT_APIS];
        if slot.len == 0 { continue; }
        crate::compact_println!(
            "  api {}",
            core::str::from_utf8(&slot.name[..slot.len as usize]).unwrap_or("?")
        );
    }
}

static SCREEN_SIZE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new((480u32 << 16) | 640);

pub(crate) fn set_screen_size(width: usize, height: usize) {
    SCREEN_SIZE.store(((height.clamp(1, 65535) as u32) << 16) | width.clamp(1, 65535) as u32, core::sync::atomic::Ordering::Relaxed);
}
fn screen_size() -> (i32, i32) {
    let size = SCREEN_SIZE.load(core::sync::atomic::Ordering::Relaxed);
    ((size & 65535) as i32, (size >> 16) as i32)
}

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Api {
    ExitProcess,
    RetroWndProcReturn,
    WriteFile,
    Yield,
    Unsupported,
    MapFile,
    LocaleId,
    CodePage,
    Registry,
    Clock,
    SetSelectors,
    MemoryProtect,
    SystemInfo,
    ClearTls,
    FileKind,
    Pcm,
    NativeFile,
    Spawn,
    Child,
    Console,
    NamedObject,
    Session,
    Section,
    MemoryQuery,
    Wait,
    NativeThread,
    RestoreContext,
    UserObject,
    WindowObject,
    WindowTree,
    Cursor,
    Graphics,
    UniqueId,
    Class,
    Atom,
    Event,
    Sync,
    UserQueue,
    MemoryReserve,
    MemoryCommit,
    MemoryDecommit,
    MemoryRelease,

}

#[derive(Clone, Copy)]
#[allow(dead_code)]
struct Gate {
    return_ip: u32,
    api: Api,
    arg_bytes: u32,
    name: &'static [u8],
}

struct Module {
    name: Vec<u8>,
    path: Vec<u8>,
    data: Vec<u8>,
    base: u32,
    size: u32,
}
impl Module {
    fn contains(&self, address: u32) -> bool {
        address >= self.base && address - self.base < self.size
    }
}

// DLLs share the image arena, aligned to Windows allocation granularity.
// Reserve the actual image extent rather than an arbitrary fixed DLL slot.
fn dll_base(modules: &[Module], size: u32) -> Result<u32, i32> {
    if size == 0 { return Err(8); }
    let end = modules.iter().try_fold(DLL_BASE_FIRST, |end, module|
        module.base.checked_add(module.size).map(|next| end.max(next)).ok_or(8))?;
    let base = end.checked_add(65535).ok_or(8)? & !65535;
    if base.checked_add(size).is_none_or(|end| end > HEAP_BASE) { return Err(8); }
    Ok(base)
}


pub(super) struct Window {
    hwnd: u32,
    parent: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    visible: bool,
    pixels: Vec<u8>,
}

#[allow(dead_code)]
enum GdiObject {
    Bitmap {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
    },
    Font,
}

#[allow(dead_code)]
struct DeviceContext {
    viewport: Option<(i32, i32, u32, u32)>,
    handle: u32,
    window: Option<u32>,
    bitmap: Option<u32>,
}

#[derive(Clone, Copy)]
struct Callback {
    gate: Gate,
    module_result: Option<u32>,
}

static ACTIVE_WINDOWS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Windows API state plus optional protected-mode DOS services for NE programs.
pub struct WindowsProcess<A: crate::Core> {
    state: WindowsState,
    dos: Option<alloc::boxed::Box<crate::kernel::dos::DosState<A>>>,
}
impl<A: crate::Core> Drop for WindowsProcess<A> {
    fn drop(&mut self) {
        if ACTIVE_WINDOWS.fetch_sub(1, core::sync::atomic::Ordering::AcqRel) == 1 {
            registry::reset();
            atoms::reset();
        }
    }
}
impl<A: crate::Core> WindowsProcess<A> {
    pub(crate) fn next_deadline(&self, now: u64) -> Option<u64> {
        [threads::next_deadline(&self.state.threads).filter(|&end| end > now),
            user_queue::next_deadline(&self.state.user_queues, now),
            self.dos.as_ref().map(|dos| dos.pc.next_timer_ns).filter(|&end| end > now && end != u64::MAX)]
            .into_iter().flatten().min()
    }
    pub(crate) fn needs_io_poll(&self) -> bool { threads::needs_io_poll(&self.state.threads) }

    pub fn user_trap(&mut self) -> Option<arch_abi::UserTrap<'_>> {
        self.dos.as_mut().map(|d| d.user_trap())
    }

    pub fn on_resume(&mut self, machine: &mut A) {
        self.state.on_resume(machine);
        if let Some(dos) = &mut self.dos {
            for (dst, &src) in dos.ldt.iter_mut().zip(self.state.ldt.iter()) {
                if src != 0 { *dst = src; }
            }
            dos.pc.vga.resume_vram(machine);
            crate::kernel::dos::planar::install(machine, &dos.pc.vga, &mut dos.runtime);
        }
    }
    pub fn on_exit(&mut self, machine: &mut A, regs: &mut Regs) {
        self.state.pcm.clear();
        named::release(machine, &mut self.state);
        if let Some(dos) = &mut self.dos { dos.on_exit(machine, regs, false); }
    }
}
impl<A: crate::Core> From<WindowsState> for WindowsProcess<A> {
    fn from(state: WindowsState) -> Self {
        ACTIVE_WINDOWS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Self { state, dos: None }
    }
}
impl<A: crate::Core> core::ops::Deref for WindowsProcess<A> {
    type Target = WindowsState;
    fn deref(&self) -> &WindowsState { &self.state }
}
impl<A: crate::Core> core::ops::DerefMut for WindowsProcess<A> {
    fn deref_mut(&mut self) -> &mut WindowsState { &mut self.state }
}

type GdiClipRect = (i32, i32, i32, i32);

#[allow(dead_code)]
pub struct WindowsState {
    pub(crate) environment: Vec<u8>,
    gates: Vec<Gate>,
    gate_stub_lo: u32,
    gate_stub_hi: u32,
    threads: threads::State,
    pcm: super::sound::pcm::Handles,
    exceptions: exceptions::State,
    registry: registry::Handles,
    ldt: Vec<u64>,
    modules: Vec<Module>,
    allocations: Vec<(u32, u32)>,
    memory: Vec<memory::Region>,
    processes: processes::State,
    session: session::State,
    sections: sections::State,
    user_objects: user_objects::State,
    user_queues: user_queue::State,
    classes: classes::State,
    protections: Vec<(u32, u32)>,
    heap_next: u32,
    tls: [u32; 64],
    console: console::Console,
    last_error: u32,
    error_mode: u32,
    pub cwd: [u8; 128],
    pub cwd_len: usize,
    exec_path: [u8; 164],
    exec_path_len: usize,
    command_line_a: u32,
    command_line_w: u32,
    next_object: u32,
    teb_base: u32,
    teb_selector: u16,
    pid: u32,
    tid: u32,
    stack_base: u32,
    stack_size: u32,
    windows: Vec<Window>,
    presentations: Vec<(u32, crate::kernel::gui::NodeId)>,
    user_events: Vec<u32>,
    // DLL initialization only; USER32 window callbacks use ordinary guest calls.
    callback: Option<Callback>,
    callback_stack: Vec<Callback>,
    callback_return: u32,
    paint_dc: u32,
    dirty: bool,
    cursor_dirty: bool,
    cursor_visible: bool,
    paint_hwnd: u32,
    gdi_objects: Vec<(u32, GdiObject)>,
    dcs: Vec<DeviceContext>,
    gdi_rops: Vec<(u32,i32)>,
    gdi_clips: Vec<(u32, Vec<GdiClipRect>)>,
    mouse_x: i32,
    mouse_y: i32,
    mouse_buttons: u8,
    win16_mode: bool,
    process_data_page: Option<crate::kernel::memory::SharedPages>,
    ldt_copy_page: Option<crate::kernel::memory::SharedPages>,
    comm: crate::kernel::platform::CommPages,
}

impl WindowsState {
    fn new() -> Self {
        Self {
            environment: environment::windows_environment(&[]),
            gates: Vec::new(),
            gate_stub_lo: 0,
            gate_stub_hi: 0,
            threads: threads::State::default(),
            pcm: Default::default(),
            exceptions: exceptions::State::default(),
            registry: registry::Handles::default(),
            ldt: vec![0],
            modules: Vec::new(),
            allocations: Vec::new(),
            memory: Vec::new(),
            processes: Default::default(),
            session: session::State::default(),
            sections: sections::State::default(),
            user_objects: user_objects::State::default(),
            user_queues: user_queue::State::default(),
            classes: classes::State::default(),
            protections: Vec::new(),
            heap_next: HEAP_BASE,
            tls: [0; 64],
            console: console::Console::new(),
            last_error: 0,
            error_mode: 0,
            cwd: [0; 128],
            cwd_len: 0,
            exec_path: [0; 164],
            exec_path_len: 0,
            command_line_a: 0,
            command_line_w: 0,
            next_object: 0x10000,
            teb_base: TEB_BASE,
            teb_selector: 0x0f,
            pid: 0,
            tid: 0,
            stack_base: 0,
            stack_size: 0,
            windows: Vec::new(),
            presentations: Vec::new(),
            user_events: Vec::new(),
            callback: None,
            callback_stack: Vec::new(),
            callback_return: 0,
            paint_dc: 0x20000,
            dirty: true,
            cursor_dirty: true,
            cursor_visible: true,
            paint_hwnd: 0,
            gdi_objects: Vec::new(),
            dcs: Vec::new(),
            gdi_rops: Vec::new(),
            gdi_clips: Vec::new(),
            mouse_x: 0,
            mouse_y: 0,
            mouse_buttons: 0,
            win16_mode: false,
            process_data_page: None,
            ldt_copy_page: None,
            comm: crate::kernel::platform::CommPages::allocate(),
        }
    }
    pub fn cwd_str(&self) -> &[u8] {
        &self.cwd[..self.cwd_len]
    }
    pub fn exec_path_str(&self) -> &[u8] {
        &self.exec_path[..self.exec_path_len]
    }
    pub fn ldt(&self) -> &[u64] { &self.ldt }
    pub fn on_resume<A: crate::Core>(&mut self, machine: &mut A) {
        crate::kernel::platform::set_active_ipc(self.comm.ipc_ptr());
        machine.load_ldt(&self.ldt);
    }
    pub fn repaint_osd(&mut self) {
        self.cursor_dirty = true;
    }
    fn wake_user(&mut self) {
        for &event in &self.user_events {
            threads::signal(&mut self.threads, event);
        }
    }
    pub fn process_key(&mut self, fds: &[thread::FdKind; thread::MAX_FDS], key: crate::KeyEvent, now: u64) {
        let pressed = crate::kernel::keyboard::update_console(&mut self.console.keyboard, key);
        if crate::kernel::keyboard::event().scan == 0 { return; }
        console::key(self, crate::kernel::keyboard::event(), crate::kernel::keyboard::control_state());
        user_queue::keyboard_event(self, crate::kernel::keyboard::event(), crate::kernel::keyboard::control_state(), now);
        self.wake_user();
        if !pressed {
            return;
        }
        if let thread::FdKind::PipeRead(p) = fds[0] {
            let event = crate::kernel::keyboard::event();
            for &character in event.characters() {
                let mut bytes = [0;4];
                let text = character.encode_utf8(&mut bytes);
                let bytes = encoding::page(self.console.input_cp).unwrap().encode(text,b'?').0;
                crate::kernel::kpipe::write(p,&bytes);
            }
        }
    }

    pub fn process_mouse(&mut self, dx: i16, dy: i16, buttons: u8, now: u64) {
        self.mouse_x = self.mouse_x.saturating_add(i32::from(dx)).clamp(0, screen_size().0 - 1);
        self.mouse_y = self.mouse_y.saturating_add(i32::from(dy)).clamp(0, screen_size().1 - 1);
        user_queue::mouse_event(self, buttons, now);
        self.mouse_buttons = buttons;
        self.cursor_dirty = true;
        self.wake_user();
    }

}

#[allow(clippy::too_many_arguments)] // Shared executable launch context.
pub fn exec_ne_into<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    tid: usize,
    _data: Vec<u8>,
    path: &[u8],
    parent_cwd: &[u8],
    launcher: Option<thread::PersonalityName>,
    cmdtail: &[u8],
    parent_env: &[u8],
) -> Result<(), i32> {
    let main_path = if launcher == Some(thread::PersonalityName::Dos) {
        crate::kernel::dos::dos_abs_to_vfs(path).unwrap_or_else(|| path.to_vec())
    } else {
        let mut b = [0u8; 164];
        crate::kernel::exec::resolve_path(path, b"", &mut b).to_vec()
    };
    let cwd = if parent_cwd.is_empty() {
        dirname(&main_path).to_vec()
    } else if parent_cwd.get(1) == Some(&b':') {
        crate::kernel::dos::dos_abs_to_vfs(&crate::kernel::exec::absolute_dos_cwd(parent_cwd)).ok_or(-2)?
    } else {
        parent_cwd.to_vec()
    };
    let system = join(crate::kernel::dos::c_root().as_bytes(), b"RETROOS/WINDOWS/SYSTEM32");
    let vdm_path = join(&system, b"WINEVDM.EXE");
    let vdm = load_windows_file(&vdm_path)
        .map(|(_, data)| data)
        .or_else(|_| crate::kernel::exec::load_file_resolved(b"/RETROOS/WINDOWS/SYSTEM32/WINEVDM.EXE"))
        .map_err(|_| -2)?;
    exec_pe_common(machine, threads, tid, vdm, &main_path, &cwd, cmdtail, parent_env, true)
}

/// Publish guest-owned top-level surfaces. USER32 owns placement and window
/// policy; the desktop composes every surface rather than discarding all but
/// the last one (for example, a game's floating status/tool window).
pub fn render<A: crate::Core>(
    _machine: &mut A,
    _bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    state: &mut WindowsState,
    _display: &mut crate::kernel::display::Display,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    publish_surfaces(state, desktop, endpoint);
}

fn publish_surfaces(
    state: &mut WindowsState,
    desktop: &mut crate::kernel::gui::Desktop,
    endpoint: crate::kernel::gui::EndpointId,
) {
    use crate::kernel::gui::{Point, PresentationKey, Rect, SurfaceKey, Transaction};
    let focus_changed = desktop.focus(endpoint);
    let pointer_changed = if state.cursor_visible {
        desktop.set_pointer(Point { x: state.mouse_x, y: state.mouse_y })
    } else { desktop.clear_pointer() };
    if !state.dirty && !state.cursor_dirty && !focus_changed && !pointer_changed {
        return;
    }
    let mut transaction = Transaction::new(endpoint);
    let mut structural = false;
    let order_changed = state.presentations.iter().map(|&(hwnd, _)| hwnd)
        .ne(state.windows.iter().filter(|w| w.parent == 0).map(|w| w.hwnd));
    state.presentations.retain(|&(hwnd, node)| {
        if state.windows.iter().any(|w| w.hwnd == hwnd && w.parent == 0) {
            true
        } else {
            transaction.destroy(node);
            structural = true;
            false
        }
    });
    for window in state.windows.iter().filter(|w| w.parent == 0) {
        let key = SurfaceKey(u64::from(window.hwnd));
        let surface = desktop.ensure_surface(endpoint, key).expect("create Windows surface");
        let geometry = Rect::new(window.x, window.y, window.width, window.height);
        let node = desktop.ensure_node(endpoint, PresentationKey(key.0), geometry)
            .expect("create Windows presentation");
        if !state.presentations.iter().any(|&(hwnd, _)| hwnd == window.hwnd) {
            state.presentations.push((window.hwnd, node));
        }
        if desktop.node_state(node).is_none_or(|current| {
            current.geometry != geometry || current.content != Some(surface)
                || current.visible != window.visible
        }) {
            transaction.set_geometry(node, geometry).attach(node, Some(surface))
                .set_visible(node, window.visible);
            structural = true;
        }
        if state.dirty {
            desktop.damage_surface(endpoint, key);
        }
        if order_changed {
            // Native surface order is supplied by guest USER32, back to front.
            transaction.raise(node);
            structural = true;
        }
    }
    if structural { desktop.commit(transaction).expect("commit Windows presentations"); }
    if order_changed {
        for (i, window) in state.windows.iter().filter(|w| w.parent == 0).enumerate() {
            if let Some(j) = state.presentations.iter().position(|&(hwnd, _)| hwnd == window.hwnd) {
                state.presentations.swap(i, j);
            }
        }
    }
    state.dirty = false;
    state.cursor_dirty = false;
}

pub fn surface_buffer(
    state: &WindowsState,
    key: crate::kernel::gui::SurfaceKey,
) -> Option<crate::kernel::gui::PixelBuffer<'_>> {
    let window = state.windows.iter().find(|w| u64::from(w.hwnd) == key.0 && w.parent == 0)?;
    crate::kernel::gui::PixelBuffer::new(
        window.width as usize,
        window.height as usize,
        window.width as usize * 4,
        if window.hwnd == state.console.hwnd { vga::PixelFormat::NATIVE }
        else { vga::PixelFormat { red_pos: 0, blue_pos: 16, ..vga::PixelFormat::NATIVE } },
        &window.pixels,
    ).ok()
}

fn descriptor(base: u32, limit: u32) -> u64 {
    let mut d = (limit & 0xffff) as u64;
    d |= ((base & 0xffff) as u64) << 16;
    d |= (((base >> 16) & 0xff) as u64) << 32;
    d |= 0xf2u64 << 40;
    d |= ((((limit >> 16) & 0x0f) as u64) | 0x40) << 48;
    d | (((base >> 24) & 0xff) as u64) << 56
}

fn module_name(name: &[u8]) -> Vec<u8> {
    let mut out = name.to_vec();
    out.make_ascii_uppercase();
    if !out.contains(&b'.') {
        out.extend_from_slice(b".DLL");
    }
    out
}

fn dirname(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&b| b == b'/')
        .map_or(b"", |n| &path[..n])
}

fn join(dir: &[u8], file: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + file.len());
    out.extend_from_slice(dir);
    if !dir.is_empty() && dir.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(file);
    out
}

fn find_module(modules: &[Module], name: &[u8]) -> Option<usize> {
    let name = module_name(name);
    modules
        .iter()
        .position(|m| m.name.eq_ignore_ascii_case(&name))
}

// DLL names are case-insensitive even when the backing filesystem is not.
fn load_windows_file(path: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i32> {
    if let Ok(data) = crate::kernel::exec::load_file_resolved(path) {
        return Ok((path.to_vec(), data));
    }
    let resolved = crate::kernel::dos::windows_abs_to_vfs(&guest_windows_path(path), false).ok_or(2)?;
    let data = crate::kernel::exec::load_file_resolved(&resolved)?;
    Ok((resolved, data))
}

fn load_dependency(name: &[u8], importer: &[u8]) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let file = module_name(name);
    let system = join(crate::kernel::dos::c_root().as_bytes(), b"RETROOS/WINDOWS/SYSTEM32");
    for path in [join(dirname(importer), &file), join(&system, &file)] {
        if let Ok(loaded) = load_windows_file(&path) {
            return Ok(loaded);
        }
    }
    crate::compact_println!(
        "Windows: missing {}",
        core::str::from_utf8(&file).unwrap_or("dll")
    );
    Err(2)
}

fn build_module_image(module: &Module) -> Result<Vec<u8>, i32> {
    let image = pe::Image::parse(&module.data).map_err(|_| 8)?;
    let end = module.base.checked_add(image.header.size_image).ok_or(8)?;
    if end >= USER_LIMIT {
        return Err(8);
    }
    let size = (image.header.size_image as usize).next_multiple_of(4096);
    let mut buf = alloc::vec![0u8; size];
    let headers = (image.header.size_headers as usize).min(module.data.len());
    buf[..headers].copy_from_slice(&module.data[..headers]);
    for section in image.sections().map_err(|_| 8)? {
        if section.raw_offset == 0 {
            continue;
        }
        let len = if section.virtual_size != 0 {
            (section.raw_size as usize).min(section.virtual_size as usize)
        } else {
            section.raw_size as usize
        };
        if len != 0 {
            let raw = section.raw_offset as usize;
            let avail = module.data.len().saturating_sub(raw);
            let copy_len = len.min(avail);
            let bytes = module.data.get(raw..raw + copy_len).ok_or(8)?;
            let dst = section.rva as usize;
            buf.get_mut(dst..dst + copy_len).ok_or(8)?.copy_from_slice(bytes);
        }
    }
    let delta = module.base.wrapping_sub(image.header.image_base);
    if delta != 0 {
        for (page, entries) in image.reloc_blocks().map_err(|_| 8)? {
            for entry in entries {
                match entry >> 12 {
                    0 => {}
                    3 => {
                        let off = page
                            .checked_add((entry & 0xfff) as u32)
                            .ok_or(8)? as usize;
                        let slot = buf.get_mut(off..off + 4).ok_or(8)?;
                        let val = u32::from_le_bytes(slot.try_into().unwrap()).wrapping_add(delta);
                        slot.copy_from_slice(&val.to_le_bytes());
                    }
                    _ => return Err(8),
                }
            }
        }
    }
    Ok(buf)
}

fn protect_module<A: crate::Core>(machine: &mut A, module: &Module) -> Result<(), i32> {
    let image = pe::Image::parse(&module.data).map_err(|_| 8)?;
    for section in image.sections().map_err(|_| 8)? {
        let size = section.virtual_size.max(section.raw_size) as usize;
        if size == 0 {
            continue;
        }
        let base = (module.base + section.rva) as usize;
        let pages = (base % 4096 + size).div_ceil(4096);
        crate::kernel::memory::protect(machine,
            base / 4096,
            pages,
            section.characteristics & 0x8000_0000 != 0,
            section.characteristics & 0x2000_0000 != 0,
        );
    }
    Ok(())
}

/// Track explicit protection changes and otherwise use the PE section flags.
fn memory_protection(state: &WindowsState, address: u32) -> Option<u32> {
    let page = address & !4095;
    if let Some(&(_, protection)) = state.protections.iter().find(|&&(p, _)| p == page) {
        return Some(protection);
    }
    if let Some(flags) = memory::permissions(state, address) {
        return Some(match flags { 0 => 2, 1 => 4, 2 => 0x20, _ => 0x40 });
    }
    for module in &state.modules {
        let Ok(image) = pe::Image::parse(&module.data) else { continue; };
        if address >= module.base && address < module.base.checked_add(image.header.size_image)? {
            for section in image.sections().ok()? {
                let start = module.base.checked_add(section.rva)?;
                let end = start.checked_add(section.virtual_size.max(section.raw_size))?;
                if address >= (start & !4095) && address < end.next_multiple_of(4096) {
                    let write = section.characteristics & 0x80000000 != 0;
                    let execute = section.characteristics & 0x20000000 != 0;
                    return Some(match (write, execute) {
                        (false, false) => 2, (true, false) => 4,
                        (false, true) => 0x20, (true, true) => 0x40,
                    });
                }
            }
            return Some(2);
        }
    }
    if (address >= state.stack_base && address < state.stack_base + state.stack_size)
        || (address >= HEAP_BASE && address < state.heap_next)
        || state.allocations.iter().any(|&(base,size)| address >= base && address < base + size)
    { Some(4) } else { None }
}

fn protection_flags(protection: u32) -> Option<(bool, bool)> {
    match protection {
        2 => Some((false, false)),
        4 | 8 => Some((true, false)),
        0x10 | 0x20 => Some((false, true)),
        0x40 | 0x80 => Some((true, true)),
        _ => None,
    }
}

fn change_protection<A: crate::Core>(machine: &mut A, state: &mut WindowsState,
                                   address: u32, size: u32, protection: u32) -> Result<u32,u32> {
    let (write,execute) = protection_flags(protection).ok_or(ERROR_INVALID_PARAMETER)?;
    let end = address.checked_add(size).filter(|&end| size != 0 && end < USER_LIMIT)
        .ok_or(ERROR_INVALID_PARAMETER)?;
    let start = address & !4095;
    let limit = end.next_multiple_of(4096);
    let old = memory_protection(state,address).ok_or(487u32)?;
    for page in (start..limit).step_by(4096) {
        if memory_protection(state,page).is_none() { return Err(487); }
        if !memory::can_protect(state, page, write, execute) { return Err(5); }
    }
    crate::kernel::memory::protect(machine, start as usize / 4096, ((limit-start)/4096) as usize, write,execute);
    for page in (start..limit).step_by(4096) {
        if let Some(entry) = state.protections.iter_mut().find(|entry| entry.0 == page) {
            entry.1 = protection;
        } else { state.protections.push((page,protection)); }
    }
    Ok(old)
}

// Both startup imports and dynamic loads follow only requested forwarders.
// Loading every export's target would pull optional DLLs into every process.
fn ensure_dependency(modules: &mut Vec<Module>, name: &[u8], importer: usize) -> Result<usize, i32> {
    if let Some(index) = find_module(modules, name) { return Ok(index); }
    let (path, data) = load_dependency(name, &modules[importer].path)?;
    let image = pe::Image::parse(&data).map_err(|_| 8)?;
    if !image.is_dll() { return Err(8); }
    let index = modules.len();
    let size = image.header.size_image;
    let base = dll_base(modules, size)?;
    modules.push(Module { name: module_name(name), path, data, base, size });
    Ok(index)
}

fn load_import_dependencies(modules: &mut Vec<Module>, start: usize) -> Result<(), i32> {
    let mut index = start;
    while index < modules.len() {
        let imports = pe::Image::parse(&modules[index].data).map_err(|_| 8)?.imports().map_err(|_| 8)?;
        for import in imports {
            let mut target = ensure_dependency(modules, &import.module, index)?;
            let mut symbol = import.symbol;
            let mut visited = Vec::new();
            loop {
                if visited.contains(&(target, symbol.clone())) { return Err(127); }
                visited.push((target, symbol.clone()));
                let image = pe::Image::parse(&modules[target].data).map_err(|_| 8)?;
                // apply_imports emits the diagnostic for absent exports.
                let Some(rva) = image.export_rva(&symbol).map_err(|_| 8)? else { break; };
                let Some((name, next)) = image.forwarder(rva).map_err(|_| 8)? else { break; };
                target = ensure_dependency(modules, &name, target)?;
                symbol = next;
            }
        }
        index += 1;
    }
    Ok(())
}

fn resolve_export(modules: &[Module], mut index: usize, symbol: &pe::ImportSymbol) -> Result<u32, i32> {
    let mut symbol = symbol.clone();
    let mut visited = Vec::new();
    loop {
        if visited.contains(&(index, symbol.clone())) { return Err(127); }
        visited.push((index, symbol.clone()));
        let module = &modules[index];
        let image = pe::Image::parse(&module.data).map_err(|_| 8)?;
        let rva = image.export_rva(&symbol).map_err(|_| 8)?.ok_or(127)?;
        if let Some((name, next)) = image.forwarder(rva).map_err(|_| 8)? {
            index = find_module(modules, &name).ok_or(2)?;
            symbol = next;
        } else { return module.base.checked_add(rva).ok_or(8); }
    }
}

fn apply_imports(modules: &[Module], index: usize, buf: &mut [u8]) -> Result<(), i32> {
    let image = pe::Image::parse(&modules[index].data).map_err(|_| 8)?;
    for import in image.imports().map_err(|_| 8)? {
        let target_index = find_module(modules, &import.module).ok_or(2)?;
        let address = resolve_export(modules, target_index, &import.symbol).inspect_err(|_| {
            let name = match &import.symbol {
                pe::ImportSymbol::Name(name) => name.clone(),
                pe::ImportSymbol::Ordinal(n) => alloc::format!("#{n}").into_bytes(),
            };
            crate::compact_println!("Windows: unresolved {}!{}",
                core::str::from_utf8(&import.module).unwrap_or("dll"),
                core::str::from_utf8(&name).unwrap_or("symbol"));
        })?;
        let off = import.iat_rva as usize;
        buf.get_mut(off..off + 4).ok_or(8)?.copy_from_slice(&address.to_le_bytes());
    }
    Ok(())
}

fn dll_initializers(modules: &[Module], start: usize) -> Result<Vec<(u32, u32)>, i32> {
    fn visit(modules: &[Module], index: usize, start: usize, seen: &mut [bool], output: &mut Vec<(u32,u32)>) -> Result<(),i32> {
        if index < start || seen[index] { return Ok(()); }
        seen[index] = true; // Circular DLL dependencies are permitted.
        let image = pe::Image::parse(&modules[index].data).map_err(|_| 8)?;
        for import in image.imports().map_err(|_| 8)? {
            let dependency = find_module(modules, &import.module).ok_or(2)?;
            visit(modules, dependency, start, seen, output)?;
            let address = resolve_export(modules, dependency, &import.symbol)?;
            if let Some(target) = modules.iter().position(|m| m.contains(address)) {
                visit(modules, target, start, seen, output)?;
            }
        }
        if image.header.entry_rva != 0 {
            output.push((modules[index].base, modules[index].base.checked_add(image.header.entry_rva).ok_or(8)?));
        }
        Ok(())
    }
    let mut seen = vec![false; modules.len()];
    let mut output = Vec::new();
    for index in start..modules.len() { visit(modules, index, start, &mut seen, &mut output)?; }
    Ok(output)
}

#[allow(dead_code)]
fn rollback_modules<A: crate::Core>(machine: &mut A, state: &mut WindowsState, start: usize) {
    for module in &state.modules[start..] {
        if let Ok(image) = pe::Image::parse(&module.data) {
            crate::kernel::memory::reset(machine, module.base as usize / 4096, (image.header.size_image as usize).div_ceil(4096));
        }
    }
    state.gates.retain(|gate| !state.modules[start..].iter().any(|module|
        module.contains(gate.return_ip)));
    state.modules.truncate(start);
}

/// Map a DLL requested after startup, retaining the process's import gates.
#[allow(dead_code)]
fn load_library<A: crate::Core>(machine: &mut A, state: &mut WindowsState, name: &[u8]) -> Result<(u32,Vec<(u32,u32)>),u32> {
    let file=name.rsplit(|&b|b==b'/' || b==b'\\').next().unwrap_or(name);
    if let Some(index)=find_module(&state.modules,file) {return Ok((state.modules[index].base,Vec::new()));}
    let raw=if file.contains(&b'.') {name.to_vec()} else {let mut path=name.to_vec();path.extend_from_slice(b".DLL");path};
    // A bare DLL name may exist only in SYSTEM32. Resolve the prospective
    // local path first, then let the dependency search handle a missing file.
    let path=windows_path(state,&raw,true)?;
    let (path,data)=match crate::kernel::exec::load_file_resolved(&path) {
        Ok(data)=>(path,data),
        Err(_)=>load_dependency(file,&state.modules[0].path).map_err(|_|126u32)?,
    };
    let image=pe::Image::parse(&data).map_err(|_|193u32)?;
    if !image.is_dll() {return Err(193);}
    let start=state.modules.len();
    let size = image.header.size_image;
    let base = dll_base(&state.modules, size).map_err(|e| e as u32)?;
    if crate::kernel::startup::trace_enabled() {
        crate::compact_dbg_println!("[win32-load] {} base={:08x}",core::str::from_utf8(&path).unwrap_or("?"),base);
    }
    state.modules.push(Module{name:module_name(file),path,data,base,size});
    let result=(|| {
        load_import_dependencies(&mut state.modules, start).map_err(|e| e as u32)?;
        let mut images = Vec::with_capacity(state.modules.len() - start);
        for module in &state.modules[start..] {
            images.push(build_module_image(module).map_err(|_| 8u32)?);
        }
        for (offset, index) in (start..state.modules.len()).enumerate() {
            apply_imports(&state.modules, index, &mut images[offset]).map_err(|_| 127u32)?;
        }
        for (module, img) in state.modules[start..].iter().zip(images.iter()) {
            crate::kernel::memory::install_private_bytes(
                machine,
                module.base as usize / 4096,
                img.len() / 4096,
                img,
                true,
                false,
            );
            protect_module(machine, module).map_err(|_| 8u32)?;
            register_module_gates(machine, module, &mut state.gates, &mut state.gate_stub_lo, &mut state.gate_stub_hi, &state.comm).map_err(|e| e as u32)?;
        }
        let dlls = dll_initializers(&state.modules, start).map_err(|e| e as u32)?;
        Ok((base,dlls))
    })();
    if result.is_err() {
        rollback_modules(machine, state, start);
    }
    result
}

/// Guest code that calls each real DLL entry with DLL_PROCESS_ATTACH, then
/// jumps to the executable. Each DllMain is stdcall and removes its own
/// arguments, so the stack the executable sees is unchanged.
fn dll_startup_stub<A: crate::Core>(
    machine: &mut A,
    dlls: &[(u32, u32)],
    exe_entry: u32,
    abort: u32,
) -> Result<u32, i32> {
    dll_startup_stub_at(machine, dlls, exe_entry, 0x7ff2_0000, abort)
}

fn dll_startup_stub_at<A: crate::Core>(machine: &mut A, dlls: &[(u32,u32)], exe_entry: u32, stub: u32, abort: u32) -> Result<u32,i32> {
    let mut code = Vec::new();
    for &(base, entry) in dlls {
        code.extend_from_slice(&[0x68, 0, 0, 0, 0]);
        code.extend_from_slice(&[0x68, 1, 0, 0, 0]);
        code.push(0x68);
        code.extend_from_slice(&base.to_le_bytes());
        code.push(0xb8);
        code.extend_from_slice(&entry.to_le_bytes());
        code.extend_from_slice(&[0xff, 0xd0]);
        // A failed attach must not fall through into the application's entry.
        code.extend_from_slice(&[0x85, 0xc0, 0x75, 14, 0x68]);
        code.extend_from_slice(&0xc0000142u32.to_le_bytes());
        code.push(0xb8);
        code.extend_from_slice(&abort.to_le_bytes());
        code.extend_from_slice(&[0xff, 0xd0, 0x0f, 0x0b]);
    }
    code.push(0x68);
    code.extend_from_slice(&exe_entry.to_le_bytes());
    code.push(0xc3);
    if code.len() > 4096 {
        return Err(8);
    }
    crate::kernel::memory::install_private_bytes(machine, stub as usize / 4096, 1, &code, false, true);
    Ok(stub)
}

const API_SPECS: &[(&[u8], &[u8], Api, u32)] = &[
    (b"RETROOS", b"RetroProcessExit", Api::ExitProcess, 4),
    (b"RETROOS", b"RetroWriteFileIpc", Api::WriteFile, 20),
    (b"RETROOS", b"RetroYield", Api::Yield, 0),
    (b"RETROOS", b"RetroMapFile", Api::MapFile, 12),
    (b"RETROOS", b"RetroCodePage", Api::CodePage, 0),
    (b"RETROOS", b"RetroLocaleId", Api::LocaleId, 0),
    (b"RETROOS", b"RetroRegistry", Api::Registry, 28),
    (b"RETROOS", b"RetroClock", Api::Clock, 4),
    (b"RETROOS", b"RetroMemoryProtect", Api::MemoryProtect, 12),
    (b"RETROOS", b"RetroNamed", Api::NamedObject, 24),
    (b"RETROOS", b"RetroSystemInfo", Api::SystemInfo, 4),
    (b"RETROOS", b"RetroClearTls", Api::ClearTls, 4),
    (b"RETROOS", b"RetroConsole", Api::Console, 20),
    (b"RETROOS", b"RetroSpawnProcess", Api::Spawn, 4),
    (b"RETROOS", b"RetroChild", Api::Child, 16),
    (b"RETROOS", b"RetroFileKind", Api::FileKind, 4),
    (b"RETROOS", b"RetroPcm", Api::Pcm, 24),
    (b"RETROOS", b"RetroFile", Api::NativeFile, 28),
    (b"RETROOS", b"RetroSession", Api::Session, 24),
    (b"RETROOS", b"RetroSection", Api::Section, 24),
    (b"RETROOS", b"RetroMemoryQuery", Api::MemoryQuery, 8),
    (b"RETROOS", b"RetroWait", Api::Wait, 20),
    (b"RETROOS", b"RetroThread", Api::NativeThread, 12),
    (b"RETROOS", b"RetroRestoreContext", Api::RestoreContext, 4),
    (b"RETROOS", b"RetroUserObject", Api::UserObject, 24),
    (b"RETROOS", b"RetroWindow", Api::WindowObject, 24),
    (b"RETROOS", b"RetroWindowTree", Api::WindowTree, 12),
    (b"RETROOS", b"RetroCursor", Api::Cursor, 8),
    (b"RETROOS", b"RetroGraphicsIpc", Api::Graphics, 12),
    (b"RETROOS", b"RetroUniqueId", Api::UniqueId, 4),
    (b"RETROOS", b"RetroClass", Api::Class, 20),
    (b"RETROOS", b"RetroAtom", Api::Atom, 20),
    (b"RETROOS", b"RetroEvent", Api::Event, 16),
    (b"RETROOS", b"RetroSync", Api::Sync, 24),
    (b"RETROOS", b"RetroQueue", Api::UserQueue, 12),
    (b"RETROOS", b"RetroSetSelectors", Api::SetSelectors, 24),
    (b"RETROOS", b"RetroMemoryReserve", Api::MemoryReserve, 8),
    (b"RETROOS", b"RetroMemoryCommit", Api::MemoryCommit, 12),
    (b"RETROOS", b"RetroMemoryDecommit", Api::MemoryDecommit, 8),
    (b"RETROOS", b"RetroMemoryRelease", Api::MemoryRelease, 4),
    (b"RETROOS", b"RetroUnsupported", Api::Unsupported, 4),
];

/// Real DLL functions execute as guest code. Only explicit INT 3 exports
/// register kernel gates, identically for startup imports and LoadLibrary.
fn register_module_gates<A: crate::Core>(
    machine: &mut A,
    module: &Module,
    gates: &mut Vec<Gate>,
    stub_lo: &mut u32,
    stub_hi: &mut u32,
    comm: &crate::kernel::platform::CommPages,
) -> Result<(), i32> {
    // Only RETROOS.DLL defines kernel gates; other DLL exports are guest code.
    if !module.name.eq_ignore_ascii_case(b"RETROOS.DLL") { return Ok(()); }
    let image = pe::Image::parse(&module.data).map_err(|_| 8)?;
    let dll_name = module.name.strip_suffix(b".DLL").unwrap_or(&module.name);
    for export in image.exports().map_err(|_| 8)? {
        if export.name == b"RetroIpcPage" {
            let va = module.base.checked_add(export.rva).ok_or(8)? as usize;
            assert!(va & 0xfff == 0, "RetroIpcPage must be page-aligned");
            comm.map_ipc(machine, va >> 12);
            continue;
        }
        let Some((_, spec_name, api, arg_bytes)) = API_SPECS.iter().find(|(dll, name, _, _)|
            dll_name.eq_ignore_ascii_case(dll) && export.name == *name)
        else { continue; };
        let min_off = (*arg_bytes as usize / 4) * 9;
        let Ok(stub) = image.bytes_at_rva(export.rva, min_off + 64) else { continue; };
        let Some(rel) = stub[min_off..].iter().position(|&b| b == 0xcc) else { continue; };
        let int3_off = min_off + rel;
        let start = module.base + export.rva;
        let int3_addr = start + int3_off as u32;
        if *stub_lo == 0 || start < *stub_lo { *stub_lo = start; }
        let end = int3_addr + 4;
        if end > *stub_hi { *stub_hi = end; }
        gates.push(Gate { return_ip: int3_addr + 1, api: *api, arg_bytes: *arg_bytes, name: *spec_name });
    }
    Ok(())
}

fn export_address(modules: &[Module], module: &[u8], name: &[u8]) -> Result<u32, i32> {
    let i = find_module(modules, module).ok_or(2)?;
    resolve_export(modules, i, &pe::ImportSymbol::Name(name.to_vec()))
}

pub(super) fn windows_path(state: &WindowsState, path: &[u8], create: bool) -> Result<Vec<u8>, u32> {
    let dos = full_windows_path(state, path);
    if let Some(vfs) = crate::kernel::dos::windows_abs_to_vfs(&dos, create) {
        return Ok(vfs);
    }
    if dos.len() >= 10
        && dos[..10].eq_ignore_ascii_case(b"C:\\WINDOWS")
        && (dos.len() == 10 || dos[10] == b'\\')
    {
        let mut alt = Vec::with_capacity(dos.len() + 8);
        alt.extend_from_slice(b"C:\\RETROOS\\WINDOWS");
        alt.extend_from_slice(&dos[10..]);
        if let Some(vfs) = crate::kernel::dos::windows_abs_to_vfs(&alt, create) {
            return Ok(vfs);
        }
    }
    Err(ERROR_FILE_NOT_FOUND)
}

/// Resolve absolute, root-relative, drive-relative, and plain relative paths.
pub(super) fn full_windows_path(state: &WindowsState, path: &[u8]) -> Vec<u8> {
    let mut raw = path.to_vec();
    for b in &mut raw {
        if *b == b'/' { *b = b'\\'; }
    }
    let cwd = if state.cwd_len == 0 { b"C:\\".to_vec() } else { guest_windows_path(state.cwd_str()) };
    let drive = cwd.first().copied().unwrap_or(b'C');
    let (prefix, rest) = if raw.len() >= 2 && raw[1] == b':' {
        if raw.get(2) == Some(&b'\\') {
            return canonical_windows_path(&raw);
        }
        let base = if raw[0].eq_ignore_ascii_case(&drive) { cwd } else { vec![raw[0], b':', b'\\'] };
        (base, &raw[2..])
    } else if raw.first() == Some(&b'\\') {
        (vec![drive, b':', b'\\'], &raw[1..])
    } else {
        (cwd, raw.as_slice())
    };
    let mut out = prefix;
    if !rest.is_empty() {
        if out.last() != Some(&b'\\') { out.push(b'\\'); }
        out.extend_from_slice(rest);
    }
    canonical_windows_path(&out)
}

fn canonical_windows_path(path: &[u8]) -> Vec<u8> {
    if path.len() < 3 || path[1] != b':' || path[2] != b'\\' {
        return path.to_vec();
    }
    let mut components: Vec<&[u8]> = Vec::new();
    for component in path[3..].split(|&b| b == b'\\') {
        if component.is_empty() || component == b"." {
            continue;
        }
        if component == b".." {
            components.pop();
        } else {
            components.push(component);
        }
    }
    let mut out = path[..3].to_vec();
    for component in components {
        if out.len() > 3 { out.push(b'\\'); }
        out.extend_from_slice(component);
    }
    out
}

pub(super) fn guest_windows_path(path: &[u8]) -> Vec<u8> {
    let root = crate::kernel::dos::c_root();
    let root = root.as_bytes();
    let root_dir = root.strip_suffix(b"/").unwrap_or(root);
    let drives: &[(u8, &[u8])] = &[
        (b'C', root_dir), (b'D', b"cdrom"), (b'H', b"host"),
        (b'A', b"floppya"), (b'B', b"floppyb"),
        (b'E', b"disk1"), (b'F', b"disk2"), (b'G', b"disk3"),
        (b'I', b"disk4"), (b'J', b"disk5"), (b'K', b"disk6"),
        (b'L', b"disk7"),
    ];
    let configured = (b'E'..=b'L').filter_map(|drive| {
        crate::kernel::dos::extra_drive_prefix(drive)
            .map(|prefix| (drive, prefix.strip_suffix(b"/").unwrap_or(prefix)))
    });
    let Some((drive, prefix)) = configured.chain(drives.iter().copied()).find(|(_, prefix)| {
        path == *prefix || path.strip_prefix(*prefix).is_some_and(|rest| rest.starts_with(b"/"))
    }) else {
        let mut out = b"C:\\".to_vec();
        out.extend(path.iter().map(|&b| if b == b'/' { b'\\' } else { b }));
        return out;
    };
    let suffix = path.strip_prefix(prefix).unwrap_or(b"");
    let relative = suffix.strip_prefix(b"/").unwrap_or(suffix);
    let mut out = vec![drive, b':', b'\\'];
    out.extend(relative.iter().map(|&b| if b == b'/' { b'\\' } else { b }));
    out
}

#[allow(clippy::too_many_arguments)]
pub fn exec_pe_into<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    tid: usize,
    data: Vec<u8>,
    path: &[u8],
    parent_cwd: &[u8],
    launcher: Option<thread::PersonalityName>,
    parent_env: &[u8],
) -> Result<(), i32> {
    let main_path = if launcher == Some(thread::PersonalityName::Dos) {
        crate::kernel::dos::dos_abs_to_vfs(path).unwrap_or_else(|| path.to_vec())
    } else {
        let mut b = [0u8; 164];
        // The launch boundary already resolved the VFS image name. Cwd
        // belongs to the child process, not to DLL/image path resolution.
        crate::kernel::exec::resolve_path(path, b"", &mut b).to_vec()
    };
    let cwd = if parent_cwd.is_empty() {
        dirname(&main_path).to_vec()
    } else if parent_cwd.get(1) == Some(&b':') {
        crate::kernel::dos::dos_abs_to_vfs(&crate::kernel::exec::absolute_dos_cwd(parent_cwd))
            .ok_or(-2)?
    } else {
        parent_cwd.to_vec()
    };
    exec_pe_common(machine, threads, tid, data, &main_path, &cwd, b"", parent_env, false)
}

#[allow(clippy::too_many_arguments)]
fn exec_pe_common<A: crate::Core>(
    machine: &mut A,
    threads: &mut thread::ThreadTable<A>,
    tid: usize,
    data: Vec<u8>,
    main_path: &[u8],
    cwd: &[u8],
    cmdtail: &[u8],
    parent_env: &[u8],
    with_dos: bool,
) -> Result<(), i32> {
    let parsed_main = pe::Image::parse(&data).map_err(|_| 8)?;
    if parsed_main.is_dll() {
        return Err(8);
    }
    let main_header = parsed_main.header;
    let mut dos = if with_dos {
        const PSP_BASE: u32 = 0x80000;
        let d = crate::kernel::dos::new_win16(machine, (PSP_BASE >> 4) as u16);
        let tail = &cmdtail[..cmdtail.len().min(126)];
        let mut psp_tail = [0u8; 128];
        psp_tail[0] = tail.len() as u8;
        psp_tail[1..1 + tail.len()].copy_from_slice(tail);
        psp_tail[1 + tail.len()] = 0;
        d.low_mem.copy_to(PSP_BASE as usize + 0x80, &psp_tail[..2 + tail.len()]);
        Some(d)
    } else {
        None
    };
    let mut modules = vec![Module {
        name: b"MAIN.EXE".to_vec(),
        path: if with_dos {
            join(
                &join(crate::kernel::dos::c_root().as_bytes(), b"RETROOS/WINDOWS/SYSTEM32"),
                b"WINEVDM.EXE",
            )
        } else {
            main_path.to_vec()
        },
        data,
        base: main_header.image_base,
        size: main_header.size_image,
    }];
    load_import_dependencies(&mut modules, 0)?;
    let mut images: Vec<Vec<u8>> = Vec::with_capacity(modules.len());
    for module in &modules {
        images.push(build_module_image(module)?);
    }
    for n in 0..modules.len() {
        apply_imports(&modules, n, &mut images[n])?;
    }
    for (module, img) in modules.iter().zip(images.iter()) {
        crate::kernel::memory::install_private_bytes(
            machine,
            module.base as usize / 4096,
            img.len() / 4096,
            img,
            true,
            false,
        );
    }
    drop(images);

    let stack_size = main_header
        .stack_reserve
        .max(if with_dos { 256 * 1024 } else { 64 * 1024 })
        .next_multiple_of(4096);
    let stack_base = STACK_TOP.checked_sub(stack_size).ok_or(8)?;
    crate::kernel::memory::reset(machine, stack_base as usize / 4096, stack_size as usize / 4096);
    crate::kernel::memory::protect(
        machine,
        stack_base as usize / 4096,
        stack_size as usize / 4096,
        true,
        false,
    );
    let process_data_page = crate::kernel::memory::SharedPages::allocate(1);
    process_data_page.map(machine, PROCESS_DATA as usize / 4096, 1, true);
    let ldt_copy_page = if with_dos {
        let p = crate::kernel::memory::SharedPages::allocate(16);
        p.map(machine, 0x7ffc_0000 / 4096, 16, true);
        Some(p)
    } else {
        None
    };

    let mut teb = [0u8; TEB_SIZE];
    let put32 = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put16 = |buf: &mut [u8], off: usize, v: u16| buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    put32(&mut teb, 0, 0xffff_ffff); // SEH end marker
    put32(&mut teb, 4, STACK_TOP);
    put32(&mut teb, 8, stack_base);
    put32(&mut teb, 0x18, TEB_BASE);
    put32(&mut teb, 0x20, tid as u32 + 1);
    put32(&mut teb, 0x24, tid as u32 + 1);
    put32(&mut teb, 0x30, PEB_BASE);
    if with_dos {
        put32(&mut teb, 0x10c, STACK_TOP - 128);
    }
    put16(&mut teb, TEB_STATIC_STRING as usize, 0);
    put16(&mut teb, TEB_STATIC_STRING as usize + 2, 522);
    put32(&mut teb, TEB_STATIC_STRING as usize + 4, TEB_BASE + TEB_STATIC_BUFFER);
    crate::kernel::memory::install_private_bytes(
        machine,
        TEB_BASE as usize / 4096,
        TEB_SIZE / 4096,
        &teb,
        true,
        false,
    );

    let mut peb = [0u8; PEB_SIZE];
    peb[4096] = 7;
    put32(&mut peb, 0x64, 1);
    put32(&mut peb, 8, modules[0].base);
    put32(&mut peb, 0x10, PROCESS_DATA);
    if ldt_copy_page.is_some() {
        put32(&mut peb, 0x220, 0x7ffc_0000);
    }
    crate::kernel::memory::install_private_bytes(
        machine,
        PEB_BASE as usize / 4096,
        PEB_SIZE / 4096,
        &peb,
        true,
        false,
    );

    let win_path = guest_windows_path(main_path);
    let cmd_a = PROCESS_DATA + 0x200;
    let cmd_w = PROCESS_DATA + 0x400;
    let mut scratch = [0u8; 1024];
    encoding::write_slice(&mut scratch[..512], &win_path, false);
    process_data_page.copy_to(0x200, &scratch[..512]);
    encoding::write_slice(&mut scratch[..1024], &win_path, true);
    process_data_page.copy_to(0x400, &scratch[..1024]);

    for module in &modules {
        protect_module(machine, module)?;
    }
    let stack = STACK_TOP - 4;
    let entry = modules[0]
        .base
        .checked_add(main_header.entry_rva)
        .ok_or(8)?;
    let dlls = dll_initializers(&modules, 1)?;
    let entry = if dlls.is_empty() {
        entry
    } else {
        let abort = export_address(&modules, b"RETROOS", b"RetroProcessExit")?;
        if let Ok(attach_module) = export_address(&modules, b"NTDLL", b"RetroWineAttachModule") {
            let initializers: Vec<_> = dlls.iter().map(|&(base, _)| (base, attach_module)).collect();
            let attach = dll_startup_stub(machine, &initializers, entry, abort)?;
            wine_startup::bootstrap(machine, &modules, 0, attach, abort, Vec::new())?
        } else {
            dll_startup_stub(machine, &dlls, entry, abort)?
        }
    };
    let current = thread::get_thread(threads, tid).ok_or(8)?;
    thread::init_process_thread(current, entry, stack);
    if current.kernel.fds[0].is_none() {
        let cpipe = thread::console_pipe();
        current.kernel.fds[0] = thread::FdKind::PipeRead(cpipe);
        crate::kernel::kpipe::add_reader(cpipe);
    }
    if current.kernel.fds[1].is_none() {
        current.kernel.fds[1] = thread::FdKind::ConsoleOut;
    }
    if current.kernel.fds[2].is_none() {
        current.kernel.fds[2] = thread::FdKind::ConsoleOut;
    }

    let mut state = WindowsState::new();
    state.win16_mode = with_dos;
    state.process_data_page = Some(process_data_page);
    state.ldt_copy_page = ldt_copy_page;
    state.pid = tid as u32 + 1;
    state.tid = tid as u32 + 1;
    state.environment = environment::windows_environment(parent_env);
    if let Some(ref mut d) = dos {
        state.comm.map_ipc(machine, (crate::kernel::dos::dos_dll_ipc_page() as usize) >> 12);
        state.ldt = d.ldt[..32].to_vec();
        let teb_idx = state.ldt.len();
        state.ldt.push(descriptor(TEB_BASE, 4095));
        let teb_sel = (teb_idx as u16) * 8 + 7;
        state.teb_selector = teb_sel;
        current.kernel.vcpu.regs.fs = u64::from(teb_sel);
    } else {
        state.ldt.push(descriptor(TEB_BASE, 4095));
        current.kernel.vcpu.regs.fs = 0x0f;
    }
    state.command_line_a = cmd_a;
    state.command_line_w = cmd_w;
    state.stack_base = stack_base;
    state.stack_size = stack_size;
    state.exec_path_len = main_path.len().min(state.exec_path.len());
    state.exec_path[..state.exec_path_len].copy_from_slice(&main_path[..state.exec_path_len]);
    state.cwd_len = cwd.len().min(state.cwd.len());
    state.cwd[..state.cwd_len].copy_from_slice(&cwd[..state.cwd_len]);

    for module in &modules {
        register_module_gates(machine, module, &mut state.gates, &mut state.gate_stub_lo, &mut state.gate_stub_hi, &state.comm)?;
    }
    state.callback_return = export_address(&modules, b"USER32", b"RetroWndProcReturn").unwrap_or(0);
    if state.callback_return == 0 {
        state.callback_return = 0x7ff6_0000;
        crate::kernel::memory::install_private_bytes(
            machine,
            state.callback_return as usize / 4096,
            1,
            &[0xcc],
            false,
            true,
        );
        state.gates.push(Gate{return_ip:state.callback_return+1,api:Api::RetroWndProcReturn,arg_bytes:0,name:b"RetroWndProcReturn"});
    }
    if main_header.subsystem == 3 {
        console::open_console(&mut state);
    }
    state.modules = modules;
    initialize_process_strings(machine, &mut state, cmdtail)?;
    initialize_environment(machine,&mut state)?;
    if let Some(ref mut d) = dos {
        d.ldt[..state.ldt.len()].copy_from_slice(&state.ldt);
        for i in 0..state.ldt.len() { d.ldt_alloc[i / 32] |= 1 << (i % 32); }
        d.dfs.init_from_vfs(&guest_windows_path(state.cwd_str()));
    }
    ACTIVE_WINDOWS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut process = WindowsProcess { state, dos };
    process.on_resume(machine);
    current.personality = thread::Personality::Windows(process);
    Ok(())
}

pub(super) fn arg<A: crate::Core>(machine: &mut A, _regs: &Regs, n: usize) -> u32 {
    ipc_read_u32(crate::kernel::memory::ipc(machine), 4064 + n * 4)
}

#[inline]
pub(super) fn ipc_read_u32(ipc: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(ipc[off..off + 4].try_into().unwrap())
}

#[inline]
pub(super) fn ipc_write_u32(ipc: &mut [u8], off: usize, val: u32) {
    ipc[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
pub(super) fn ipc_write_i32(ipc: &mut [u8], off: usize, val: i32) {
    ipc[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
pub(super) fn ipc_write_u64(ipc: &mut [u8], off: usize, val: u64) {
    ipc[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[inline]
pub(super) fn ipc_zero(ipc: &mut [u8], off: usize, len: usize) {
    ipc[off..off + len].fill(0);
}

fn finish<A: crate::Core>(_machine: &A, regs: &mut Regs, _gate: Gate, result: u32) {
    regs.rax = result as u64;
}

fn fail(state: &mut WindowsState, error: u32, result: u32) -> u32 {
    state.last_error = error;
    result
}

fn io_write_ipc<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    handle: usize,
    len: usize,
    write_actual: bool,
    output_cp: u32,
) -> u32 {
    if handle >= thread::MAX_FDS || len > 4092 {
        return 0;
    }
    let mut data = [0u8; 4092];
    data[..len].copy_from_slice(&crate::kernel::memory::ipc(machine)[..len]);
    let n = match kt.fds[handle] {
        thread::FdKind::ConsoleOut => {
            let text = encoding::page(output_cp).unwrap().decode(&data[..len], false).unwrap();
            for &b in text.as_bytes() { crate::term::putchar(b); }
            crate::kernel::term::mark_dirty();
            len as i32
        }
        thread::FdKind::PipeWrite(p) => crate::kernel::kpipe::write(p, &data[..len]),
        thread::FdKind::Vfs(h) => crate::kernel::vfs::write_by_handle(machine, h, &data[..len]),
        _ => -1,
    };
    if n < 0 {
        return 0;
    }
    if write_actual {
        ipc_write_u32(crate::kernel::memory::ipc(machine), 0, n as u32);
    }
    1
}

#[allow(dead_code)]
fn dc_bitmap(state: &WindowsState, dc: u32) -> Option<u32> {
    state
        .dcs
        .iter()
        .find(|item| item.handle == dc)
        .and_then(|item| item.bitmap)
}

#[allow(dead_code)]
struct RenderTarget<'a> {
    dirty: Option<&'a mut bool>,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    clip_width: u32,
    clip_height: u32,
    pixels: &'a mut Vec<u8>,
}

#[allow(dead_code)]
fn target_mut(
    state: &mut WindowsState,
    dc: u32,
) -> Option<RenderTarget<'_>> {
    let viewport = state.dcs.iter().find(|d| d.handle == dc).and_then(|d| d.viewport);
    let window = if dc == state.paint_dc { Some(state.paint_hwnd) } else { state.dcs.iter().find(|d| d.handle == dc).and_then(|d| d.window) };
    if let Some(hwnd) = window {
        let window = state.windows.iter().find(|window| window.hwnd == hwnd)?;
        let (vx, vy, clip_width, clip_height) = viewport.unwrap_or((0, 0, window.width, window.height));
        let (mut x, mut y, mut parent) = (window.x, window.y, window.parent);
        let mut root = hwnd;
        while parent != 0 {
            let window = state.windows.iter().find(|window| window.hwnd == parent)?;
            root = window.hwnd;
            if window.parent != 0 {
                x = x.saturating_add(window.x);
                y = y.saturating_add(window.y);
            }
            parent = window.parent;
        }
        if root == hwnd { x = 0; y = 0; }
        let dirty = &mut state.dirty;
        return state.windows.iter_mut().find(|window| window.hwnd == root).map(|window| {
            let need = window.width as usize * window.height as usize * 4;
            if window.pixels.len() != need {
                window.pixels.resize(need, 0xc0);
            }
            RenderTarget {
                dirty: Some(dirty),
                width: window.width,
                height: window.height,
                origin_x: x.saturating_add(vx),
                origin_y: y.saturating_add(vy),
                clip_width,
                clip_height,
                pixels: &mut window.pixels,
            }
        });
    }
    let bitmap = dc_bitmap(state, dc)?;
    state.gdi_objects.iter_mut().find_map(|(handle, object)| {
        if *handle != bitmap {
            return None;
        }
        match object {
            GdiObject::Bitmap {
                width,
                height,
                pixels,
            } => Some(RenderTarget {
                dirty: None,
                width: *width,
                height: *height,
                origin_x: 0,
                origin_y: 0,
                clip_width: *width,
                clip_height: *height,
                pixels,
            }),
            _ => None,
        }
    })
}

#[allow(dead_code)]
fn put_pixel(state: &mut WindowsState, dc: u32, x: i32, y: i32, color: u32) {
    let rop = state.gdi_rops.iter().find(|(h,_)|*h==dc).map_or(13,|(_,r)|*r) - 1;
    if state.gdi_clips.iter().find(|(h,_)| *h==dc).is_some_and(|(_,r)| !r.iter().any(|&(l,t,r,b)| l<=x && x<r && t<=y && y<b)) { return; }

    let Some(target) = target_mut(state, dc) else {
        return;
    };
    if x < 0 || y < 0 || x >= target.clip_width as i32 || y >= target.clip_height as i32 {
        return;
    }
    let x = x.saturating_add(target.origin_x);
    let y = y.saturating_add(target.origin_y);
    if x < 0 || y < 0 || x >= target.width as i32 || y >= target.height as i32 { return; }
    let at = (y as usize * target.width as usize + x as usize) * 4;
    if at + 4 <= target.pixels.len() {
        let old = u32::from_le_bytes(target.pixels[at..at+4].try_into().unwrap());
        let mut mixed = 0;
        if rop&1!=0 {mixed |= !color & !old;}
        if rop&2!=0 {mixed |= !color & old;}
        if rop&4!=0 {mixed |= color & !old;}
        if rop&8!=0 {mixed |= color & old;}
        target.pixels[at..at + 4].copy_from_slice(&(mixed & 0x00ff_ffff).to_le_bytes());
        if let Some(dirty) = target.dirty { *dirty = true; }
    }
}

fn dispatch<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    state: &mut WindowsState,
    _regs: &mut Regs,
    api: Api,
) -> u32 {
    let a: [u32; 7] = {
        let ipc = crate::kernel::memory::ipc(machine);
        core::array::from_fn(|i| ipc_read_u32(ipc, 4064 + i * 4))
    };
    match api {
        Api::Yield => 0,
        Api::UserQueue => user_queue::call(machine, state, [a[0], a[1], a[2]]),
        Api::Sync => threads::sync(machine, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::Event => threads::event(machine, state, a[0], a[1], a[2], a[3]),
        Api::Atom => atoms::call(machine, [a[0], a[1], a[2], a[3], a[4]]),
        Api::Class => classes::call(machine, state, [a[0], a[1], a[2], a[3], a[4]]),
        Api::UniqueId => {
            let id = user_objects::next_id();
            crate::kernel::memory::ipc(machine)[..8].copy_from_slice(&id.to_le_bytes());
            0
        },
        Api::Graphics => graphics::call(machine, state, [a[0], a[1], a[2]]),
        Api::Cursor => user_objects::cursor_call(machine, state, [a[0], a[1]]),
        Api::WindowTree => user_objects::tree_call(machine, state, [a[0], a[1], a[2]]),
        Api::WindowObject => user_objects::window_call(machine, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::UserObject => user_objects::call(machine, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::MemoryQuery => {
            let Some(info) = memory::query(state, a[0]) else { return 0xc000000d; };
            let ipc = crate::kernel::memory::ipc(machine);
            for (i, value) in info.into_iter().enumerate() { ipc_write_u32(ipc, i * 4, value); }
            0
        },
        Api::Section => sections::call(machine, kt, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::Session => session::call(machine, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::NamedObject => named::call(machine, state, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::NativeFile => native_file::call(machine, kt, state, a),
        Api::Pcm => super::sound::pcm::call(machine, &mut state.pcm, [a[0], a[1], a[2], a[3], a[4], a[5]]),
        Api::Console => console::call(machine, state, [a[0], a[1], a[2], a[3], a[4]]),
        Api::FileKind => match kt.fds.get(a[0] as usize) {
            Some(thread::FdKind::Vfs(_) | thread::FdKind::Dir { .. }) => 1,
            Some(thread::FdKind::ConsoleOut) => 2,
            Some(thread::FdKind::PipeRead(_) | thread::FdKind::PipeWrite(_)) => 3,
            _ => 0,
        },
        Api::ClearTls => threads::clear_tls(machine, &mut state.threads, a[0]),
        Api::SystemInfo => {
            let [reserved, committed] = memory::statistics(state);
            let ipc = crate::kernel::memory::ipc(machine);
            ipc_write_u32(ipc, 0, crate::kernel::phys_mm::total_page_count() as u32);
            ipc_write_u32(ipc, 4, crate::kernel::phys_mm::free_page_count() as u32);
            ipc_write_u32(ipc, 8, reserved);
            ipc_write_u32(ipc, 12, committed);
            0
        },
        Api::MemoryProtect => change_protection(machine, state, a[0], a[1], a[2]).unwrap_or(0),
        Api::SetSelectors => {
            let entries: [(u32, u64); 2] = core::array::from_fn(|i| (
                a[i * 3], u64::from(a[i * 3 + 1]) | (u64::from(a[i * 3 + 2]) << 32)));
            for &(selector, descriptor) in &entries {
                if selector == 0 { continue; }
                if selector > 65535 || selector & 7 != 7 || selector >> 3 < 32
                    || (descriptor != 0 && (descriptor >> 44 & 7 != 7)) { return 0xc000000d; }
            }
            for (selector, descriptor) in entries {
                if selector == 0 { continue; }
                let index = (selector >> 3) as usize;
                if state.ldt.len() <= index { state.ldt.resize(index + 1, 0); }
                state.ldt[index] = descriptor;
            }
            machine.load_ldt(&state.ldt);
            0
        },
        Api::Clock => {
            let Some(unix) = crate::kernel::clock::rtc_unix_timestamp() else { return 0xc0000001; };
            let now = machine.now() / 100;
            let ipc = crate::kernel::memory::ipc(machine);
            ipc[0..8].copy_from_slice(&((u64::from(unix) + 11_644_473_600) * 10_000_000).to_le_bytes());
            ipc[8..16].copy_from_slice(&now.to_le_bytes());
            ipc[16..20].copy_from_slice(&(-crate::kernel::clock::utc_offset_minutes()).to_le_bytes());
            0
        },
        Api::Registry => registry::call(machine, &mut state.registry, a),
        Api::CodePage => u32::from(lib::codepage::current_codepage().id),
        Api::LocaleId => lib::locale::current().lcid,
        Api::MapFile => {
            let len = a[0] as usize;
            if len == 0 || len > 4032 { return 0xc000000d; }
            let name = crate::kernel::memory::ipc(machine)[..len].to_vec();
            let Ok(path) = windows_path(state, &name, false) else { return 0xc0000034; };
            let Ok(data) = crate::kernel::exec::load_file_resolved(&path) else { return 0xc0000034; };
            let Some(size) = u32::try_from(data.len()).ok().and_then(|n| n.checked_add(4095)).map(|n| n & !4095) else { return 0xc0000017; };
            if size == 0 { return 0xc000011e; }
            let base = memory::call(machine, state, Api::MemoryReserve, 0, size, 0);
            if base == 0 { return 0xc0000017; }
            if memory::call(machine, state, Api::MemoryCommit, base, size, 1) == 0 {
                memory::call(machine, state, Api::MemoryRelease, base, 0, 0);
                return 0xc0000017;
            }
            crate::kernel::memory::install_private_bytes(
                machine,
                base as usize / 4096,
                size as usize / 4096,
                &data,
                false,
                false,
            );
            let ipc = crate::kernel::memory::ipc(machine);
            ipc_write_u32(ipc, 0, base);
            ipc_write_u32(ipc, 4, data.len() as u32);
            0
        },
        Api::MemoryReserve | Api::MemoryCommit | Api::MemoryDecommit | Api::MemoryRelease => {
            let base = a[0];
            let size = if api == Api::MemoryRelease { 0 } else { a[1] };
            let flags = if api == Api::MemoryCommit { a[2] } else { 0 };
            memory::call(machine, state, api, base, size, flags)
        },
        Api::WriteFile => io_write_ipc(
            machine, kt, a[0] as usize, a[2] as usize, a[3] != 0, state.console.output_cp,
        ),
        Api::RetroWndProcReturn => 0,
        Api::ExitProcess | Api::Unsupported | Api::Spawn | Api::Child | Api::Wait | Api::NativeThread | Api::RestoreContext => unreachable!(),
    }
}

// Keep Windows-only call frames off the shared DOS/Linux event dispatcher.
#[inline(never)]
pub fn handle_event<A: crate::Core>(
    machine: &mut A,
    bios: &mut crate::kernel::bios_display::BiosDisplayWorkspace<A>,
    kt: &mut thread::KernelThread<A>,
    process: &mut WindowsProcess<A>,
    regs: &mut Regs,
    event: crate::KernelEvent,
) -> thread::KernelAction {
    let state = &mut process.state;
    if matches!(event, crate::KernelEvent::SoftInt(3))
        && regs.code_seg() == dos_abi::USER_INT_SEL
        && regs.ip32() == dos_abi::DLL_VEC_FALLBACK_OFF + 1
    {
        let vec = crate::kernel::user_int::pop_dpmi_vec_fallback(machine, state.ldt(), regs);
        return handle_event(machine, bios, kt, process, regs, crate::KernelEvent::SoftInt(vec));
    }
    if matches!(event, crate::KernelEvent::SoftInt(3))
        && regs.code_seg() == arch_abi::USER_CS
        && !state.gates.iter().any(|g| g.return_ip == regs.ip32())
    {
        if regs.rax as u32 == crate::kernel::os_syscall::SYS_SIGRETURN && process.dos.is_some() {
            let mut saved = Regs::empty();
            let bytes = bytemuck::bytes_of_mut(&mut saved);
            bytes.copy_from_slice(&crate::kernel::memory::ipc(machine)[..bytes.len()]);
            match regs.rbx as u32 {
                2 => {
                    let fault_cr2 = u64::from(regs.rcx as u32);
                    *regs = saved;
                    let gp_event = u64::from(dos_abi::USER_TRAP_GP_EVENT);
                    let decoded = if (gp_event..0xFFFE_0000).contains(&saved.cr2) {
                        let info = saved.err_code;
                        regs.cr2 = 0;
                        regs.int_num = 13;
                        regs.err_code = 0;
                        match (saved.cr2 - gp_event) as u32 {
                            dos_abi::USER_TRAP_GP_HLT => crate::KernelEvent::Hlt,
                            dos_abi::USER_TRAP_GP_SOFTINT => crate::KernelEvent::SoftInt(info as u8),
                            dos_abi::USER_TRAP_GP_EXCEPTION => {
                                let vec = saved.int_num as u8;
                                regs.int_num = saved.int_num;
                                regs.err_code = info;
                                regs.cr2 = fault_cr2;
                                crate::KernelEvent::Exception(vec)
                            }
                            _ => crate::KernelEvent::Fault,
                        }
                    } else if saved.cr2 >= 0xFFFE_0000 {
                        crate::KernelEvent::Fault
                    } else {
                        crate::KernelEvent::Exception(14)
                    };
                    return handle_event(machine, bios, kt, process, regs, decoded);
                }
                8 => {
                    let vector = regs.rcx as u8;
                    *regs = saved;
                    regs.int_num = u64::from(vector);
                    return handle_event(machine, bios, kt, process, regs, crate::KernelEvent::Exception(vector));
                }
                6 => {
                    let iopl = regs.frame.rflags & u64::from(arch_abi::eflags::IOPL_MASK);
                    let vm = saved.frame.rflags & u64::from(arch_abi::eflags::VM_FLAG) != 0;
                    if !vm {
                        saved.frame.cs |= 3;
                        saved.frame.ss |= 3;
                    }
                    saved.frame.rflags = (saved.frame.rflags & !u64::from(arch_abi::eflags::IOPL_MASK))
                        | u64::from(arch_abi::eflags::IF_FLAG | 0x2)
                        | iopl;
                    *regs = saved;
                    return thread::KernelAction::Done;
                }
                4 | 5 => {
                    *regs = saved;
                    return thread::KernelAction::Done;
                }
                _ => {}
            }
        }
        if regs.rax as u32 == crate::kernel::os_syscall::SYS_MODIFY_LDT
            && regs.rbx as u32 == 0
        {
            let idx = regs.rcx as usize;
            let desc = state.ldt.get(idx).copied().unwrap_or(0);
            crate::kernel::memory::ipc(machine)[..8].copy_from_slice(&desc.to_le_bytes());
            regs.rax = if desc != 0 { 0 } else { (-22i32) as u32 as u64 };
            return thread::KernelAction::Done;
        }
        if regs.rax as u32 == dos_abi::SYS_DISPLAY
            && regs.rbx as u32 == dos_abi::DISPLAY_GET_DOS_INIT
            && let Some(d) = &process.dos
        {
            crate::kernel::dos::write_dos_init_ipc(machine, d);
            regs.rax = 0;
            return thread::KernelAction::Done;
        }
        return crate::kernel::os_syscall::dispatch(
            machine,
            kt,
            regs,
            None,
            |_, bytes| {
                for &b in bytes {
                    lib::log::debug_byte(b);
                }
            },
            |_, _, _, _, _, _| false,
        );
    }
    match event {
        crate::KernelEvent::Hlt if process.dos.is_some() => thread::KernelAction::Done,
        crate::KernelEvent::Irq => {
            let ip = regs.ip32();
            if !(state.gate_stub_lo..state.gate_stub_hi).contains(&ip)
                && !threads::schedule(machine, state, &mut kt.fx_state, regs)
            {
                kt.state = thread::ThreadState::Blocked;
            }
            thread::KernelAction::Done
        }
        crate::KernelEvent::SoftInt(3) => {
            let Some(gate) = state
                .gates
                .iter()
                .copied()
                .find(|g| g.return_ip == regs.ip32())
            else {
                crate::compact_println!("Windows: invalid API gate at {:#x}", regs.ip32());
                return thread::KernelAction::Exit(-1);
            };
            if let Some(action) = threads::call(machine,state,kt,regs,gate) { return action; }
            if gate.api == Api::Unsupported {
                let ptr = arg(machine, regs, 0);
                crate::compact_println!("Wine backend not implemented (arg={:#x})", ptr);
                return thread::KernelAction::Exit(-38);
            }
            if gate.api == Api::ExitProcess {
                return thread::KernelAction::Exit(arg(machine, regs, 0) as i32);
            }
            if gate.api == Api::Spawn { return processes::spawn(machine,state,regs,gate); }
            if gate.api == Api::Child { return processes::call(machine,state,regs,gate); }
            note_api(gate.name);
            if crate::kernel::startup::trace_enabled() {
                crate::compact_dbg_println!("[win32] {}", core::str::from_utf8(gate.name).unwrap_or("?"));
            }
            if gate.api == Api::RetroWndProcReturn {
                let Some(callback) = state.callback.take() else {
                    crate::compact_dbg_println!("Windows: stray WNDPROC return");
                    return thread::KernelAction::Exit(-1);
                };
                let result = callback.module_result.map_or(regs.rax as u32, |base| {
                    if regs.rax == 0 { fail(state,1114,0) } else { base }
                });
                state.callback=state.callback_stack.pop();
                finish(machine, regs, callback.gate, result);
                return thread::KernelAction::Done;
            }
            let result = dispatch(machine, kt, state, regs, gate.api);
            if gate.api == Api::SetSelectors && result == 0
                && let Some(dos) = &mut process.dos {
                    for (dst, &src) in dos.ldt.iter_mut().zip(state.ldt.iter()) {
                        if src != 0 { *dst = src; }
                    }
                }
            finish(machine, regs, gate, result);
            if !threads::schedule(machine,state,&mut kt.fx_state,regs) {kt.state=thread::ThreadState::Blocked;}
            thread::KernelAction::Done
        }
        // Metal reports an unhandled #GP from its instruction monitor as
        // Fault. Wine must receive it too (e.g. restoring a freed selector).
        crate::KernelEvent::Exception(0)
            if exceptions::deliver(machine, state, &mut kt.fx_state, regs, 0xc0000094) => thread::KernelAction::Done,
        crate::KernelEvent::Exception(6)
            if exceptions::deliver(machine, state, &mut kt.fx_state, regs, 0xc000001d) => thread::KernelAction::Done,
        crate::KernelEvent::Exception(13 | 14) | crate::KernelEvent::Fault
            if exceptions::deliver(machine,state,&mut kt.fx_state,regs,0xc0000005) => thread::KernelAction::Done,
        crate::KernelEvent::Exception(16)
            if {
                let code = x87_exception_code(&kt.fx_state);
                exceptions::deliver(machine, state, &mut kt.fx_state, regs, code)
            } => thread::KernelAction::Done,
        crate::KernelEvent::Exception(19)
            if {
                let code = sse_exception_code(&kt.fx_state);
                exceptions::deliver(machine, state, &mut kt.fx_state, regs, code)
            } => thread::KernelAction::Done,
        crate::KernelEvent::PageFault { .. } => {
            unreachable!("page faults are handled by the event loop")
        }
        _ => {
            crate::compact_println!(
                "Windows: unhandled event {} at {:#x} (fcw={:#06x} fsw={:#06x} mxcsr={:#x})",
                crate::FmtEvent(event),
                regs.ip32(),
                kt.fx_state.fcw(),
                kt.fx_state.fsw(),
                kt.fx_state.mxcsr(),
            );
            crate::compact_println!("Windows fault: cs={:#x} ss={:#x} fs={:#x} ds={:#x} es={:#x} sp={:#x} ax={:#x} bx={:#x} cx={:#x} dx={:#x}",regs.frame.cs,regs.frame.ss,regs.fs,regs.ds,regs.es,regs.sp32(),regs.rax,regs.rbx,regs.rcx,regs.rdx);
            for module in &state.modules {
                if module.contains(regs.ip32()) {
                    crate::compact_println!("Windows fault in {}+{:#x}",core::str::from_utf8(&module.name).unwrap_or("?"),regs.ip32()-module.base);
                }
            }

            thread::KernelAction::Exit(-1)
        }
    }
}

fn x87_exception_code(fx: &arch_abi::FxState) -> u32 {
    let fcw = fx.fcw();
    let fsw = fx.fsw();
    let unmasked = fsw & !fcw & 0x3f;
    if unmasked & 0x01 != 0 {
        if fsw & 0x40 != 0 { 0xc0000092 } else { 0xc0000090 }
    } else if unmasked & 0x04 != 0 {
        0xc000008e
    } else if unmasked & 0x08 != 0 {
        0xc0000091
    } else if unmasked & 0x10 != 0 {
        0xc0000093
    } else if unmasked & 0x20 != 0 {
        0xc000008f
    } else if unmasked & 0x02 != 0 {
        0xc000008d
    } else {
        0xc0000090
    }
}

fn sse_exception_code(fx: &arch_abi::FxState) -> u32 {
    let mxcsr = fx.mxcsr();
    let unmasked = mxcsr & !(mxcsr >> 7) & 0x3f;
    if unmasked & 0x01 != 0 {
        0xc0000090
    } else if unmasked & 0x04 != 0 {
        0xc000008e
    } else if unmasked & 0x08 != 0 {
        0xc0000091
    } else if unmasked & 0x10 != 0 {
        0xc0000093
    } else if unmasked & 0x20 != 0 {
        0xc000008f
    } else if unmasked & 0x02 != 0 {
        0xc000008d
    } else {
        0xc0000090
    }
}

#[cfg(test)]
mod forwarder_tests {
    use super::*;

    fn module(name: &[u8], base: u32, forward: Option<&[u8]>) -> Module {
        let data = pe::export_test_image(forward);
        let size = pe::Image::parse(&data).unwrap().header.size_image;
        Module { name: name.to_vec(), path: name.to_vec(), base, data, size }
    }

    #[test]
    fn large_dlls_reserve_their_full_image_and_keep_next_load_aligned() {
        let mut large = module(b"LARGE.DLL", DLL_BASE_FIRST, None);
        large.size = 0x0175_f000; // Wine's WINED3D exceeds the former 16 MiB slot.
        assert_eq!(dll_base(core::slice::from_ref(&large), 0x2000), Ok(0x1176_0000));
        assert!(large.contains(large.base + large.size - 1));
        assert!(!large.contains(large.base + large.size));
        assert!(!large.contains(0x1176_0000));
        let next = module(b"NEXT.DLL", 0x1176_0000, None);
        assert_eq!(dll_base(&[large, next], 0x1000), Ok(0x1177_0000));
    }

    #[test]
    fn dll_arena_rejects_overflow_and_exhaustion() {
        let mut full = module(b"FULL.DLL", HEAP_BASE - 65536, None);
        full.size = 65536;
        assert_eq!(dll_base(core::slice::from_ref(&full), 1), Err(8));
        full.base = u32::MAX;
        assert_eq!(dll_base(&[full], 1), Err(8));
        assert_eq!(dll_base(&[], 0), Err(8));
    }

    #[test]
    fn follows_name_then_ordinal_forwarder_and_rejects_cycles() {
        let mut modules = vec![
            module(b"FIRST.DLL", 0x10000000, Some(b"second.Entry")),
            module(b"SECOND.DLL", 0x11000000, Some(b"THIRD.#7")),
            module(b"THIRD.DLL", 0x12000000, None),
        ];
        let symbol = pe::ImportSymbol::Name(b"Entry".to_vec());
        assert_eq!(resolve_export(&modules, 0, &symbol), Ok(0x12000300));
        modules[2] = module(b"THIRD.DLL", 0x12000000, Some(b"FIRST.Entry"));
        assert_eq!(resolve_export(&modules, 0, &symbol), Err(127));
        modules.pop();
        assert_eq!(resolve_export(&modules, 0, &symbol), Err(2));
    }
}

#[cfg(test)]
mod path_tests {
    use super::{full_windows_path, guest_windows_path, WindowsState};

    #[test]
    fn resolves_drive_relative_paths() {
        let mut state = WindowsState::new();
        assert_eq!(full_windows_path(&state, b"C:MC"), b"C:\\MC");
        assert_eq!(full_windows_path(&state, b"\\MC"), b"C:\\MC");
        assert_eq!(full_windows_path(&state, b"MC"), b"C:\\MC");
        assert_eq!(full_windows_path(&state, b"C:\\MC"), b"C:\\MC");
        let cwd = [crate::kernel::dos::c_root().as_bytes(), b"MC"].concat();
        state.cwd[..cwd.len()].copy_from_slice(&cwd);
        state.cwd_len = cwd.len();
        assert_eq!(full_windows_path(&state, b"C:FILE"), b"C:\\MC\\FILE");
        assert_eq!(full_windows_path(&state, b"\\FILE"), b"C:\\FILE");
        assert_eq!(full_windows_path(&state, b"."), b"C:\\MC");
        assert_eq!(full_windows_path(&state, b".\\*"), b"C:\\MC\\*");
        assert_eq!(full_windows_path(&state, b"..\\FILE"), b"C:\\FILE");
    }

    #[test]
    fn maps_drive_roots_to_windows_paths() {
        assert_eq!(guest_windows_path(b"cdrom"), b"D:\\");
        assert_eq!(guest_windows_path(b"cdrom/GAMES"), b"D:\\GAMES");
        assert_eq!(guest_windows_path(b"host"), b"H:\\");
        assert_eq!(guest_windows_path(b"disk1/TOOLS"), b"E:\\TOOLS");
    }
}

#[cfg(test)]
mod damage_tests {
    use super::*;

    #[test]
    fn independent_windows_keep_surfaces_geometry_and_z_order() {
        use crate::kernel::gui::{Content, Desktop, EndpointId, SurfaceKey};
        let mut state = WindowsState::new();
        state.cursor_visible = false;
        for (hwnd, x, width, color) in [(10, 0, 4, 0x0000ffu32), (11, 2, 2, 0xff0000)] {
            state.windows.push(Window { hwnd, parent: 0, x, y: 0, width, height: 1,
                visible: true, pixels: color.to_le_bytes().repeat(width as usize) });
        }
        let mut desktop = Desktop::new();
        let endpoint = EndpointId(1);
        let mut compose = |state: &mut WindowsState| {
            state.dirty = true;
            publish_surfaces(state, &mut desktop, endpoint);
            let content: Vec<_> = state.windows.iter().map(|w| {
                let key = SurfaceKey(u64::from(w.hwnd));
                Content { id: desktop.ensure_surface(endpoint, key).unwrap(),
                    buffer: surface_buffer(state, key).unwrap() }
            }).collect();
            let mut output = Vec::new();
            desktop.compose_surfaces(&content, 4, 1, vga::PixelFormat::NATIVE, &mut output).unwrap();
            output.chunks_exact(4).map(|p| u32::from_le_bytes(p.try_into().unwrap())).collect::<Vec<_>>()
        };
        assert_eq!(compose(&mut state), vec![0xff0000, 0xff0000, 0xff, 0xff]);
        state.windows.swap(0, 1);
        assert_eq!(compose(&mut state), vec![0xff0000; 4]);
        state.windows[1].visible = false;
        let output = compose(&mut state);
        assert_eq!(&output[2..], &[0xff, 0xff]);
        state.windows.remove(0);
        compose(&mut state);
        assert_eq!(state.presentations.len(), 1);
        assert!(surface_buffer(&state, SurfaceKey(11)).is_none());
    }

}

pub(crate) fn poll_threads<A: crate::Core>(machine:&mut A,kt:&mut thread::KernelThread<A>,process:&mut WindowsProcess<A>,regs:&mut Regs) {
    shared_data::update(machine);
    user_queue::poll(machine,&mut process.state);
    threads::poll(machine,kt,&mut process.state,regs);
}

fn initialize_environment<A: crate::Core>(machine:&mut A,state:&mut WindowsState)->Result<(),i32> {
    shared_data::initialize(machine);
    let text=alloc::string::String::from_utf8_lossy(&state.environment);
    let units:Vec<u16>=text.encode_utf16().collect();
    let size=((units.len()*2+4095)&!4095) as u32;
    let base=memory::call(machine,state,Api::MemoryReserve,0,size,0);
    if base==0 {return Err(-12);}
    if memory::call(machine,state,Api::MemoryCommit,base,size,1)==0 {
        memory::call(machine,state,Api::MemoryRelease,base,0,0);
        return Err(-12);
    }
    let mut env_bytes = Vec::with_capacity(units.len() * 2);
    for unit in &units {
        env_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    crate::kernel::memory::install_private_bytes(
        machine,
        base as usize / 4096,
        size as usize / 4096,
        &env_bytes,
        true,
        false,
    );
    if let Some(ref page) = state.process_data_page {
        page.copy_to(0x48, &base.to_le_bytes());
        page.copy_to(0x290, &((units.len() * 2) as u32).to_le_bytes());
        page.copy_to(0x294, &1u32.to_le_bytes());
    }
    Ok(())
}

fn process_cwd(path:&[u8])->Vec<u8> {
    let mut path=guest_windows_path(path);
    if path.last()!=Some(&b'\\'){path.push(b'\\');}
    path
}
fn initialize_process_strings<A:crate::Core>(_machine:&mut A,state:&mut WindowsState,cmdtail:&[u8])->Result<(),i32>{
    let page = state.process_data_page.as_ref().ok_or(-8)?;
    page.copy_to(0, &4096u32.to_le_bytes());
    page.copy_to(4, &0x298u32.to_le_bytes());
    page.copy_to(8, &1u32.to_le_bytes());
    page.copy_to(0x10, &0x7c000001u32.to_le_bytes());
    // Wine's GetStdHandle reads the normalized process parameters. Native
    // file handles carry the same tag as handles returned by NtCreateFile.
    for (field, fd) in [(0x18usize, 0u32), (0x1c, 1), (0x20, 2)] {
        page.copy_to(field, &(0x40000000 | fd).to_le_bytes());
    }
    let image=guest_windows_path(state.exec_path_str());
    let mut cmdline = image.clone();
    if !cmdtail.is_empty() {
        cmdline.push(b' ');
        cmdline.extend_from_slice(cmdtail);
    }
    let cwd=process_cwd(state.cwd_str());
    let mut buf = [0u8; 512];
    for (field,buffer,value) in [(0x24usize,0x400usize,cwd.as_slice()),
        (0x30,0x600,b"C:\\RETROOS\\WINDOWS\\SYSTEM32;C:\\RETROOS\\WINDOWS\\SYSTEM".as_slice()),
        (0x38,0x800,image.as_slice()),(0x40,0xa00,cmdline.as_slice())] {
        let units=encoding::encode(value,true);
        if units.len()>=256{return Err(-8);}
        buf.fill(0);
        encoding::write_slice(&mut buf, value, true);
        page.copy_to(buffer, &buf);
        page.copy_to(field, &((units.len() * 2) as u16).to_le_bytes());
        page.copy_to(field + 2, &512u16.to_le_bytes());
        page.copy_to(field + 4, &(PROCESS_DATA + buffer as u32).to_le_bytes());
    }
    state.command_line_w=PROCESS_DATA+0xa00;
    Ok(())
}
