//! Resident scanout and composition. VGA and VBE consume their device
//! registers and memory at beam phases, on either the guest or media core.
use super::*;
use alloc::{boxed::Box, vec::Vec};
use crate::kernel::{gui, media};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static REFRESH_HZ: AtomicU32 = AtomicU32::new(70);
static LAST_FRAME: AtomicU32 = AtomicU32::new(u32::MAX);
static PHASE_DRIVEN: AtomicBool = AtomicBool::new(false);
static NEXT_PHASE_US: AtomicU32 = AtomicU32::new(0);
fn set_deadline(ns: u64) {
    NEXT_PHASE_US.store(ns.div_ceil(1000) as u32, Ordering::Relaxed);
}
fn frame_period() -> u32 {
    let now = crate::kernel::portio::now_ns();
    let hz = u64::from(REFRESH_HZ.load(Ordering::Relaxed));
    ((now / 1_000_000_000) * hz + (now % 1_000_000_000) * hz / 1_000_000_000) as u32
}
fn due() -> bool {
    if PHASE_DRIVEN.load(Ordering::Relaxed) {
        let now = (crate::kernel::portio::now_ns() / 1000) as u32;
        return now.wrapping_sub(NEXT_PHASE_US.load(Ordering::Relaxed)) as i32 >= 0;
    }
    let frame = frame_period();
    LAST_FRAME.load(Ordering::Relaxed) != frame
}

fn deadline(now: u64) -> u64 {
    if PHASE_DRIVEN.load(Ordering::Relaxed) {
        // The compact deadline wraps every ~71 minutes. Interpret it against
        // the iteration's time sample, including an already-due phase.
        let micros = NEXT_PHASE_US.load(Ordering::Relaxed)
            .wrapping_sub((now / 1000) as u32) as i32;
        if micros <= 0 { now } else { (now / 1000 + micros as u64) * 1000 }
    } else {
        let hz = u64::from(REFRESH_HZ.load(Ordering::Relaxed).max(1));
        let frame = (u128::from(now) * u128::from(hz) / 1_000_000_000) as u32;
        if LAST_FRAME.load(Ordering::Relaxed) != frame { now } else {
            ((u128::from(now) * u128::from(hz) / 1_000_000_000 + 1)
                * 1_000_000_000).div_ceil(u128::from(hz)) as u64
        }
    }
}

enum VideoSink {
    Framebuffer(Framebuffer),
    Host,
}

/// Generic `UserToKernel` RGB framebuffer surface shared between a Ring-3
/// personality (e.g. Ring-3 3dfx Voodoo in `DOS.DLL`) and kernel scanout.
pub struct UserSurface {
    pages: crate::kernel::platform::SharedPages,
    width: AtomicU32,
    height: AtomicU32,
    seq: AtomicU32,
    presented_seq: AtomicU32,
}

impl UserSurface {
    pub fn new(pages: crate::kernel::platform::SharedPages) -> alloc::sync::Arc<Self> {
        alloc::sync::Arc::new(Self {
            pages,
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            seq: AtomicU32::new(0),
            presented_seq: AtomicU32::new(0),
        })
    }

    pub fn set_frame(&self, width: u32, height: u32) {
        self.width.store(width, Ordering::Relaxed);
        self.height.store(height, Ordering::Relaxed);
        self.seq.fetch_add(1, Ordering::Release);
    }

    pub fn active(&self) -> bool {
        self.width.load(Ordering::Relaxed) != 0 && self.height.load(Ordering::Relaxed) != 0
    }

    pub fn dimensions(&self) -> (usize, usize) {
        (
            self.width.load(Ordering::Relaxed) as usize,
            self.height.load(Ordering::Relaxed) as usize,
        )
    }

    pub fn copy_frame(&self, dst: &mut [u8], bpp: usize, force: bool) -> bool {
        let seq = self.seq.load(Ordering::Acquire);
        if !force && seq == self.presented_seq.load(Ordering::Relaxed) {
            return false;
        }
        let (w, h) = self.dimensions();
        let bytes = w.saturating_mul(h).saturating_mul(bpp);
        if bytes == 0 || bytes > self.pages.bytes().len() || bytes > dst.len() {
            return false;
        }
        self.pages.copy_from(0, &mut dst[..bytes]);
        self.presented_seq.store(seq, Ordering::Relaxed);
        true
    }
}

pub(super) struct Video {
    sink: VideoSink,
    format: PixelFormat,
    device: Option<vga::scanout::Scanout>,
    device_epoch: u32,
    device_ready: Option<(vga::VgaMode, u64)>,
    presented: Vec<u8>,
    owner: Option<gui::EndpointId>,
    user_surface: Option<alloc::sync::Arc<UserSurface>>,
    scanout: Box<Scanout>,
    scene: Option<gui::ResidentScene>,
    composed: Vec<u8>,
    row: Vec<u8>,
    canvas: (usize, usize),
    last_output: Option<(usize, usize)>,
    announced: bool,
    next_present_ns: u64,
}
impl Video {
    fn new(sink: VideoSink, format: PixelFormat) -> Self {
        let (canvas, row) = match &sink {
            VideoSink::Framebuffer(fb) => (
                (fb.width, fb.height),
                alloc::vec![0; fb.width * usize::from(format.bytes_per_pixel)],
            ),
            VideoSink::Host => ((0, 0), Vec::new()),
        };
        Self { sink, format, device: None, device_epoch: 0, device_ready: None, presented: Vec::new(), owner: None, user_surface: None, scanout: Scanout::new_boxed(),
            scene: None, composed: Vec::new(), row,
            canvas, last_output: None, announced: false, next_present_ns: 0 }
    }
    pub(super) fn invalidate(&mut self) {
        self.last_output = None;
    }
    fn retire_dos_scanout(&mut self) {
        self.device = None;
        self.user_surface = None;
        self.owner = None;
        self.device_ready = None;
    }
    fn render(&mut self) {
        // A slow presenter must yield before beam catch-up as well as before
        // output. Otherwise the catch-up itself can consume the guest's entire
        // publication window on a single CPU.
        let present_started = crate::kernel::portio::now_ns();
        if present_started < self.next_present_ns {
            set_deadline(self.next_present_ns);
            return;
        }
        if self.owner.is_some() && self.scene.is_none() { return; }
        if let Some(device) = &mut self.device {
            if self.device_epoch != crate::kernel::dos::scanout_epoch() { return; }
            let now = crate::kernel::portio::now_ns();
            let completed = device.advance(now, &mut self.scanout.surface, media::checkpoint);
            set_deadline(device.deadline_ns());
            if self.device_epoch != crate::kernel::dos::scanout_epoch() { return; }
            if let Some(mode) = completed {
                self.device_ready = Some((mode, device.present_after_ns(now)));
            }
            let Some((mode, after)) = self.device_ready else { return };
            if now < after {
                set_deadline(device.deadline_ns().min(after));
                return;
            }
            self.device_ready = None;
            core::mem::swap(&mut self.scanout.surface, &mut self.presented);
            let (w, h) = vga::dimensions(mode);
            self.scanout.geo = (w, h, w, h, w, h);
            self.scanout.mode = Some(mode);
            self.scanout.pal.fmt = self.format;
        }
        // Scanout phases above remain current even when the physical sink is
        // slow. A completed copy must leave time before presenting again:
        // checkpoints can finish another VGA frame during that same copy.
        let _stall = crate::kernel::portio::StallWatch::new("video render/present");
        if let Some(surface) = &self.user_surface {
            if !surface.copy_frame(&mut self.scanout.surface, usize::from(self.format.bytes_per_pixel), false) {
                return;
            }
        }
        if let Some(device) = &mut self.device {
            let mut cooperate = || {
                media::checkpoint();
                if self.device_epoch == crate::kernel::dos::scanout_epoch() {
                    let now = crate::kernel::portio::now_ns();
                    if now >= device.deadline_ns() {
                        if let Some(mode) = device.advance(now, &mut self.scanout.surface, media::checkpoint) {
                            self.device_ready = Some((mode, device.present_after_ns(now)));
                        }
                        set_deadline(self.device_ready.map_or(device.deadline_ns(),
                            |(_, after)| device.deadline_ns().min(after)));
                    }
                }
            };
            match &self.sink {
                VideoSink::Framebuffer(fb) => {
                    present_image(fb, self.format, self.canvas, &mut self.last_output,
                        &mut self.scene, &mut self.composed, &mut self.row,
                        Some((self.scanout.geo.0, self.scanout.geo.1, self.format, &self.presented)),
                        &mut cooperate);
                }
                VideoSink::Host => {
                    present_host_image(self.format, self.canvas, &mut self.scene, &mut self.composed,
                        Some((self.scanout.geo.0, self.scanout.geo.1, self.format, &self.presented)));
                }
            }
        } else {
            let image = self.user_surface.as_ref().and_then(|_| self.scanout.surface());
            match &self.sink {
                VideoSink::Framebuffer(fb) => {
                    present_image(fb, self.format, self.canvas, &mut self.last_output,
                        &mut self.scene, &mut self.composed, &mut self.row, image, &mut media::checkpoint);
                }
                VideoSink::Host => {
                    present_host_image(self.format, self.canvas, &mut self.scene, &mut self.composed, image);
                }
            }
        }
        finish_present();
        if !self.announced {
            if media::enabled() {
                if self.device.is_some() {
                    crate::compact_dbg_println!("Video service: phase-driven VGA scanout");
                } else {
                    crate::compact_dbg_println!("Video service: rendering at {} Hz", REFRESH_HZ.load(Ordering::Relaxed));
                }
            }
            self.announced = true;
        }
        // A slow frame drops missed refreshes rather than immediately doing
        // another full frame. Leave a publication window for the guest core.
        LAST_FRAME.store(frame_period(), Ordering::Relaxed);
        let finished = crate::kernel::portio::now_ns();
        let interval = 1_000_000_000 / u64::from(REFRESH_HZ.load(Ordering::Relaxed).max(1));
        self.next_present_ns = if finished.saturating_sub(present_started) >= interval {
            finished.saturating_add(interval)
        } else { 0 };
        if self.next_present_ns != 0 { set_deadline(self.next_present_ns); }

    }
}

/// Presentation reads a stable completed image. Its checkpoints keep beam
/// fetches moving even while a slow physical framebuffer is being copied.
#[allow(clippy::too_many_arguments)] // Borrows disjoint renderer fields while scanout advances.
fn present_image(fb: &Framebuffer, format: PixelFormat, canvas: (usize, usize),
    last_output: &mut Option<(usize, usize)>, scene: &mut Option<gui::ResidentScene>,
    composed: &mut Vec<u8>, row: &mut Vec<u8>, image: Option<(usize, usize, PixelFormat, &[u8])>,
    cooperate: &mut dyn FnMut()) {
    let (width, height, pixels) = if let Some(scene) = scene {
        let live = image.and_then(|(w, h, pixel_format, pixels)| {
            gui::PixelBuffer::new(w, h, w * usize::from(pixel_format.bytes_per_pixel), pixel_format, pixels).ok()
        });
        scene.render(live, canvas.0, canvas.1, format, composed);
        (canvas.0, canvas.1, &composed[..])
    } else if let Some((width, height, _, pixels)) = image {
        (width, height, pixels)
    } else {
        return;
    };
    let output = if (width, height) == canvas { canvas }
        else { native_output_size(fb.width, fb.height, width, height) };
    if *last_output != Some(output) {
        clear_packed_bars_cooperative(fb, format, output, cooperate);
        *last_output = Some(output);
    }
    blit_packed_cooperative(fb, format, output,
        PackedSource { width, height, pixels, row }, cooperate);
}

fn present_host_image(
    format: PixelFormat,
    canvas: (usize, usize),
    scene: &mut Option<gui::ResidentScene>,
    composed: &mut Vec<u8>,
    image: Option<(usize, usize, PixelFormat, &[u8])>,
) {
    if let Some(scene) = scene {
        let live = image.and_then(|(w, h, pixel_format, pixels)| {
            gui::PixelBuffer::new(w, h, w * usize::from(pixel_format.bytes_per_pixel), pixel_format, pixels).ok()
        });
        scene.render(live, canvas.0, canvas.1, format, composed);
        present_host_shadow(FrameLayout::Desktop, canvas.0, canvas.1, format, composed);
    } else if let Some((width, height, pixel_format, pixels)) = image {
        present_host_shadow(FrameLayout::Dos(dos_scaling()), width, height, pixel_format, pixels);
    }
}

impl Display {
    pub(crate) fn resident_video(&self) -> bool {
        self.framebuffer().is_some() || self.is_host()
    }
    pub(crate) fn pause_video(&self) {
        if let Some(service) = &self.video { service.pause(); }
    }
    fn video_service(&mut self) -> Option<&media::VideoService<Video>> {
        let sink = if let Some(fb) = self.framebuffer() {
            VideoSink::Framebuffer(fb.clone())
        } else if self.is_host() {
            VideoSink::Host
        } else {
            return None;
        };
        // Retire the earlier one-shot presenter before transferring its sink.
        if let Some(work) = self.presentation.take() { drop(work); }
        if self.video.is_none() {
            self.video = Some(media::VideoService::new(Video::new(sink, self.rgb), due, deadline, Video::render));
        }
        self.video.as_ref()
    }

    /// Bind a device lifetime and backing store. Register writes are already
    /// visible to the consumer; there is no per-write configuration to publish.
    pub(crate) fn bind_vga(&mut self, device: &vga::VgaState,
        memory: vga::memory::SharedMemory, epoch: u32, owner: Option<gui::EndpointId>) -> bool {
        let Some(service) = self.video_service() else { return false };
        if let Some(mut video) = service.try_lock() {
            if video.device.as_ref().is_none_or(|old| !old.same_device(device, &memory))
                || video.device_epoch != epoch || video.owner != owner
                || (owner.is_none() && video.scene.is_some())
            {
                video.device = Some(vga::scanout::Scanout::new(device, memory,
                    video.format, crate::kernel::portio::now_ns()));
                video.device_epoch = epoch;
                video.device_ready = None;
                video.user_surface = None;
                video.owner = owner;
                if owner.is_none() { video.scene = None; }
            }
            if let Some(mode) = device.current_mode() {
                let (w, h) = vga::dimensions(mode);
                // VGA timing registers can briefly describe nonsense during a
                // mode set. Bound reservations; standard modes fit this limit.
                if w <= 2048 && h <= 1024 {
                    let pixels = (w * h).max(720 * 480);
                    let video = &mut *video;
                    let device = video.device.as_mut().unwrap();
                    device.reserve(pixels, &mut video.scanout.surface);
                    device.reserve(pixels, &mut video.presented);
                }
            }
            set_deadline(video.device.as_ref().unwrap().deadline_ns().max(video.next_present_ns));
            PHASE_DRIVEN.store(true, Ordering::Relaxed);
        }
        service.activate();
        true
    }

    pub(crate) fn publish_user_surface(&mut self,
        surface: &alloc::sync::Arc<UserSurface>, owner: Option<gui::EndpointId>,
    ) -> bool {
        let Some(service) = self.video_service() else { return false };
        if let Some(mut video) = service.try_lock() {
            let (w, h) = surface.dimensions();
            if w != 0 && h != 0 && w <= 4096 && h <= 4096 {
                video.device = None;
                if video.user_surface.as_ref().is_none_or(|old| !alloc::sync::Arc::ptr_eq(old, surface)) {
                    video.user_surface = Some(surface.clone());
                }
                let format = video.format;
                video.scanout.packed_surface(w, h, format);
                video.owner = owner;
                if owner.is_none() { video.scene = None; }
            }
        }
        PHASE_DRIVEN.store(false, Ordering::Relaxed);
        REFRESH_HZ.store(60, Ordering::Relaxed);
        service.activate();
        true
    }

    pub(crate) fn publish_composition<'a, A: crate::Core>(
        &mut self, machine: &A, windows: &mut gui::WindowManager, width: usize, height: usize,
        dos_scanout: bool,
        resolve: impl Fn(gui::EndpointId, gui::SurfaceKey) -> Option<gui::PixelBuffer<'a>>,
    ) -> bool {
        let Some(service) = self.video_service() else { return false };
        if let Some(mut video) = service.try_publish() {
            let sample = crate::kernel::osd_profile::Sample::start(machine);
            // DOS EXEC can hand this same display to a Linux terminal before
            // the batch helper gets a display tick. Its old VGA beam then
            // refers to an obsolete VRAM epoch. Keeping it would gate all
            // composition, including the host monitor, on that stopped beam.
            // The outgoing DOS window now uses its retained snapshot.
            if !dos_scanout {
                video.retire_dos_scanout();
                PHASE_DRIVEN.store(false, Ordering::Relaxed);
                REFRESH_HZ.store(60, Ordering::Relaxed);
            }
            let owner = video.owner;
            let format = video.format;
            windows.publish_processes(&mut video.scene, resolve, owner, format);
            let step = usize::from(video.format.bytes_per_pixel);
            video.composed.resize(width * height * step, 0);
            video.canvas = (width, height);
            sample.finish(machine, crate::kernel::osd_profile::Stage::Snapshot, 0);
        }
        let sample = crate::kernel::osd_profile::Sample::start(machine);
        service.activate();
        sample.finish(machine, crate::kernel::osd_profile::Stage::Register, 0);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_handoff_renders_after_outgoing_vga_epoch_stops() {
        let (framebuffer, pixels) = super::super::tests::test_framebuffer(4, 2, 16, 0, 0);
        let mut video = Video::new(VideoSink::Framebuffer(framebuffer), PixelFormat::NATIVE);
        let displayed = || pixels.iter().map(|byte| byte.load(core::sync::atomic::Ordering::Relaxed))
            .collect::<alloc::vec::Vec<_>>();
        let dos = crate::kernel::bios_display::EmulatedVga::initial_mode3();
        static PLANES: [core::sync::atomic::AtomicU8; 4 * 65536] =
            [const { core::sync::atomic::AtomicU8::new(0) }; 4 * 65536];
        let memory = vga::memory::Memory::from_bytes(&PLANES);
        video.device = Some(vga::scanout::Scanout::new(&dos.state, memory, video.format, 0));
        video.device_epoch = crate::kernel::dos::scanout_epoch().wrapping_sub(1);
        video.owner = Some(gui::EndpointId(1));
        let endpoint = crate::kernel::linux::CONSOLE_ENDPOINT;
        let mut windows = gui::WindowManager::new(gui::Presentation::Desktop);
        let desktop = windows.desktop_mut();
        let surface = desktop.ensure_surface(endpoint, gui::SurfaceKey(1)).unwrap();
        let node = desktop.ensure_node(endpoint, gui::PresentationKey(1), gui::Rect::new(0, 0, 4, 2)).unwrap();
        let mut transaction = gui::Transaction::new(endpoint);
        transaction.attach(node, Some(surface)).set_visible(node, true);
        desktop.commit(transaction).unwrap();
        let green = [0x0000ff00u32.to_le_bytes(); 8].concat();
        windows.publish_processes(&mut video.scene,
            |_, _| gui::PixelBuffer::new(4, 2, 16, video.format, &green).ok(),
            video.owner, video.format);
        video.composed.resize(32, 0);
        video.render();
        assert_eq!(displayed(), [0; 32]);
        // A completed VGA frame has swapped its back buffer into presented.
        // Its geometry may survive even when the replacement buffer is empty.
        video.scanout.geo = (4, 2, 4, 2, 4, 2);
        assert!(video.scanout.surface().is_none());
        video.retire_dos_scanout();
        video.render();
        assert_eq!(displayed(), green);

        // A later terminal frame uses only the compositor's retained pixels.
        let blue = [0x000000ffu32.to_le_bytes(); 8].concat();
        windows.desktop_mut().damage_surface(endpoint, gui::SurfaceKey(1));
        windows.publish_processes(&mut video.scene,
            |_, _| gui::PixelBuffer::new(4, 2, 16, video.format, &blue).ok(),
            video.owner, video.format);
        video.render();
        assert_eq!(displayed(), blue);
    }
}
