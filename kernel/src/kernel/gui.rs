#![cfg_attr(not(test), allow(dead_code))]
//! Personality-neutral windowing mechanisms.
//!
//! This is deliberately not a widget toolkit or a desktop policy.  A Windows
//! personality may interpret a node as an HWND, OS/2 as a PM window, Linux as
//! a Wayland surface, and DOS as a virtual display head.  The kernel only sees
//! an owned hierarchy of rectangular presentation nodes with opaque content
//! and an input endpoint.
//!
//! Nodes are born invisible.  A personality can construct one, then atomically
//! attach content, establish geometry, and reveal it with [`Scene::commit`].
//! This is the same boundary a compositor needs: incomplete state is never
//! observable by rendering or hit testing.

use alloc::{vec, vec::Vec};

/// The personality server or session that receives input for a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointId(pub u32);

/// Stable identity of a producer's submitted image buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SurfaceId(pub u64);

/// Stable surface role within one personality endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SurfaceKey(pub u64);

/// Stable presentation role within one personality endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PresentationKey(pub u64);

/// Stable identity of a top-level window as understood by the window manager.
/// The first personality adapters expose one primary window per endpoint;
/// native Windows/OS/2 personalities can later allocate additional ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WindowId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presentation {
    Desktop,
    Fullscreen(WindowId),
}

/// Presentation preference retained independently for each top-level window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowMode {
    Windowed,
    Fullscreen,
}

/// Borrowed view of one completed image buffer.
#[derive(Clone, Copy, Debug)]
pub struct PixelBuffer<'a> {
    pub width: usize,
    pub height: usize,
    pub stride: usize,
    pub format: vga::PixelFormat,
    pixels: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferError {
    InvalidFormat,
    InvalidStride,
    TooShort,
    Overflow,
}

impl<'a> PixelBuffer<'a> {
    pub fn new(
        width: usize,
        height: usize,
        stride: usize,
        format: vga::PixelFormat,
        pixels: &'a [u8],
    ) -> Result<Self, BufferError> {
        if !valid_format(format) {
            return Err(BufferError::InvalidFormat);
        }
        let row_bytes = width
            .checked_mul(format.bytes_per_pixel as usize)
            .ok_or(BufferError::Overflow)?;
        if stride < row_bytes {
            return Err(BufferError::InvalidStride);
        }
        let required = stride.checked_mul(height).ok_or(BufferError::Overflow)?;
        if pixels.len() < required {
            return Err(BufferError::TooShort);
        }
        Ok(Self {
            width,
            height,
            stride,
            format,
            pixels,
        })
    }

}

#[derive(Clone, Copy, Debug)]
pub struct Content<'a> {
    pub id: SurfaceId,
    pub buffer: PixelBuffer<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeError {
    InvalidOutputFormat,
    Overflow,
}

/// Generation-tagged handle.  Destroying and reusing a slot cannot make a
/// stale personality handle refer to a different window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NodeId {
    slot: u32,
    generation: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

/// Half-open rectangle: the right and bottom edges are outside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn contains(self, point: Point) -> bool {
        let px = i64::from(point.x);
        let py = i64::from(point.y);
        let left = i64::from(self.x);
        let top = i64::from(self.y);
        px >= left
            && py >= top
            && px < left + i64::from(self.width)
            && py < top + i64::from(self.height)
    }
}

/// Local coordinates in which a node accepts input.  Visual content and input
/// are independent: an invisible-sized input proxy or a click-through visual
/// node requires no special case in the compositor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputRegion {
    Bounds,
    Empty,
    Rects(Vec<Rect>),
}

impl InputRegion {
    fn contains(&self, point: Point, size: Size) -> bool {
        match self {
            Self::Bounds => Rect::new(0, 0, size.width, size.height).contains(point),
            Self::Empty => false,
            Self::Rects(rects) => rects.iter().any(|rect| rect.contains(point)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub owner: EndpointId,
    pub parent: Option<NodeId>,
    /// Position in parent coordinates and the node's local extent.
    pub geometry: Rect,
    /// Optional local clip applied to this node and its descendants.
    pub clip: Option<Rect>,
    pub input: InputRegion,
    pub content: Option<SurfaceId>,
    pub visible: bool,
    /// Reserved for composition; it deliberately does not change hit testing.
    pub opacity: u8,
    children: Vec<NodeId>,
}

impl Node {
    pub fn children(&self) -> &[NodeId] {
        &self.children
    }
}

#[derive(Clone, Debug)]
struct Slot {
    generation: u32,
    node: Option<Node>,
}

#[derive(Clone, Debug, Default)]
pub struct Scene {
    slots: Vec<Slot>,
    /// Back-to-front order.  Child arrays use the same convention.
    roots: Vec<NodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub node: NodeId,
    pub endpoint: EndpointId,
    pub local: Point,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SceneError {
    StaleNode(NodeId),
    NotOwner(NodeId),
    InvalidParent(NodeId),
    Cycle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    endpoint: EndpointId,
    key: PresentationKey,
    node: NodeId,
}

#[derive(Debug)]
struct Surface {
    owner: EndpointId,
    key: SurfaceKey,
    id: SurfaceId,
    dirty: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceError {
    Unknown(SurfaceId),
    NotOwner(SurfaceId),
    Exhausted,
}

/// Event-loop-owned graphical state.
///
/// Every personality retains its complete node tree and every visible endpoint
/// participates in composition and pointer hit testing. Keyboard focus is an
/// independent endpoint selection, not visibility or repaint policy.
#[derive(Debug)]
pub struct Desktop {
    scene: Scene,
    keyboard_focus: Option<EndpointId>,
    pointer: Option<Point>,
    bindings: Vec<Binding>,
    surfaces: Vec<Surface>,
    next_surface: u64,
    /// Scene configuration changed (geometry, visibility, stacking, pointer,
    /// or attachment). Surface pixel changes are tracked on `Surface` instead.
    scene_dirty: bool,
    revision: u64,
}

impl Default for Desktop {
    fn default() -> Self {
        Self {
            scene: Scene::default(),
            keyboard_focus: None,
            pointer: None,
            bindings: Vec::new(),
            surfaces: Vec::new(),
            next_surface: 0,
            scene_dirty: true,
            revision: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwitcherComposition {
    active: EndpointId,
    highlighted: EndpointId,
    node: NodeId,
    target: Rect,
}

struct SwitcherRegions<'a> {
    local: bool,
    layout: Option<SwitcherComposition>,
    damage: &'a [Rect],
    focused: Option<EndpointId>,
}

pub struct ComposedFrame<'a> {
    pub pixels: &'a mut Vec<u8>,
    pub damage: Vec<Rect>,
}

impl Desktop {
    pub fn new() -> Self {
        Self::default()
    }

    fn damage_scene(&mut self) {
        self.scene_dirty = true;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn focus(&mut self, endpoint: EndpointId) -> bool {
        let changed = self.keyboard_focus != Some(endpoint);
        self.keyboard_focus = Some(endpoint);
        if changed {
            self.scene.raise_endpoint(endpoint);
            self.damage_scene();
        }
        changed
    }

    pub fn focused(&self) -> Option<EndpointId> {
        self.keyboard_focus
    }

    /// Set the compositor-owned pointer position in desktop coordinates.
    pub fn set_pointer(&mut self, point: Point) -> bool {
        let changed = self.pointer != Some(point);
        self.pointer = Some(point);
        if changed {
            self.damage_scene();
        }
        changed
    }

    /// Hide the compositor pointer while preserving the application's position.
    pub fn clear_pointer(&mut self) -> bool {
        let changed = self.pointer.take().is_some();
        if changed { self.damage_scene(); }
        changed
    }

    /// Return the retained node for `(endpoint, key)`, creating it invisible
    /// on first use. Node identity survives focus changes.
    pub fn ensure_node(
        &mut self,
        endpoint: EndpointId,
        key: PresentationKey,
        geometry: Rect,
    ) -> Result<NodeId, SceneError> {
        if let Some(binding) = self
            .bindings
            .iter()
            .find(|binding| binding.endpoint == endpoint && binding.key == key)
        {
            return Ok(binding.node);
        }
        let node = self.scene.create(endpoint, None, geometry)?;
        self.damage_scene();
        self.bindings.push(Binding {
            endpoint,
            key,
            node,
        });
        Ok(node)
    }

    /// Place a new application window in a small cascade. Existing nodes keep
    /// their position when their producer publishes another frame.
    pub fn ensure_window_node(
        &mut self,
        endpoint: EndpointId,
        key: PresentationKey,
        geometry: Rect,
    ) -> Result<NodeId, SceneError> {
        if self.bindings.iter().any(|binding| binding.endpoint == endpoint && binding.key == key) {
            return self.ensure_node(endpoint, key, geometry);
        }
        let windows = self.scene.roots.iter().filter(|&&root| {
            self.scene.node(root).is_some_and(|node| node.visible
                && node.owner != endpoint && node.owner != EndpointId(u32::MAX))
        }).count();
        let step = (windows % 4) as i32;
        self.ensure_node(endpoint, key, Rect::new(
            geometry.x.saturating_add(step * 20),
            geometry.y.saturating_add(step * 16),
            geometry.width, geometry.height,
        ))
    }

    pub fn geometry(&self, node: NodeId) -> Option<Rect> {
        self.scene.node(node).map(|node| node.geometry)
    }

    pub fn node_state(&self, node: NodeId) -> Option<&Node> {
        self.scene.node(node)
    }

    /// Bounding size of all visible top-level presentations in output space.
    pub fn extent(&self) -> Size {
        let mut size = Size::default();
        for &root in &self.scene.roots {
            let Some(node) = self.scene.node(root) else { continue };
            if !node.visible {
                continue;
            }
            let right = i64::from(node.geometry.x) + i64::from(node.geometry.width);
            let bottom = i64::from(node.geometry.y) + i64::from(node.geometry.height);
            size.width = size.width.max(right.clamp(0, i64::from(u32::MAX)) as u32);
            size.height = size.height.max(bottom.clamp(0, i64::from(u32::MAX)) as u32);
        }
        size
    }

    /// Return the stable surface for `(endpoint, key)`, creating an empty one
    /// on first use. Its identity survives buffer-size and focus changes.
    pub fn ensure_surface(
        &mut self,
        endpoint: EndpointId,
        key: SurfaceKey,
    ) -> Result<SurfaceId, SurfaceError> {
        if let Some(surface) = self
            .surfaces
            .iter()
            .find(|surface| surface.owner == endpoint && surface.key == key)
        {
            return Ok(surface.id);
        }
        let raw = self.next_surface.checked_add(1).ok_or(SurfaceError::Exhausted)?;
        self.next_surface = raw;
        let id = SurfaceId(raw);
        self.surfaces.push(Surface { owner: endpoint, key, id, dirty: true });
        self.damage_scene();
        Ok(id)
    }

    /// Record that a producer replaced the pixels of one retained surface.
    /// Pixel storage remains producer-owned; this is content damage, not a
    /// scene transaction, and therefore does not change the desktop revision.
    pub fn damage_surface(&mut self, endpoint: EndpointId, key: SurfaceKey) {
        if let Some(surface) = self.surfaces.iter_mut()
            .find(|surface| surface.owner == endpoint && surface.key == key)
        {
            surface.dirty = true;
        }
    }

    pub fn surface_id(&self, endpoint: EndpointId, key: SurfaceKey) -> Option<SurfaceId> {
        self.surfaces
            .iter()
            .find(|surface| surface.owner == endpoint && surface.key == key)
            .map(|surface| surface.id)
    }

    pub fn surface_endpoints(&self) -> impl Iterator<Item = EndpointId> + '_ {
        self.surfaces.iter().map(|surface| surface.owner)
    }

    /// Retire every presentation and surface owned by a task that has exited.
    /// A later task may reuse its endpoint number, but must get fresh bindings.
    pub fn remove_endpoint(&mut self, endpoint: EndpointId) {
        let roots: Vec<_> = self.scene.roots.iter().copied().filter(|&root| {
            self.scene.node(root).is_some_and(|node| node.owner == endpoint)
        }).collect();
        for root in roots {
            self.scene.destroy_subtree(root);
        }
        self.bindings.retain(|binding| binding.endpoint != endpoint);
        self.surfaces.retain(|surface| surface.owner != endpoint);
        if self.keyboard_focus == Some(endpoint) {
            self.keyboard_focus = None;
        }
        self.damage_scene();
    }

    pub fn commit(&mut self, transaction: Transaction) -> Result<(), SceneError> {
        self.scene.commit(transaction)?;
        self.damage_scene();
        self.bindings
            .retain(|binding| self.scene.node(binding.node).is_some());
        Ok(())
    }

    pub fn compose(
        &self,
        contents: &[Content<'_>],
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError> {
        self.scene.compose(contents, width, height, format, output)
    }

    /// Composite immutable views of process-owned surfaces.
    pub fn compose_surfaces(
        &self,
        contents: &[Content<'_>],
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError> {
        self.compose_surfaces_with(contents, None, width, height, format, output)
    }

    fn compose_surfaces_with(
        &self,
        contents: &[Content<'_>],
        system: Option<Content<'_>>,
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError> {
        let resolve = |id| {
            if let Some(content) = system.filter(|content| content.id == id) {
                return Some(content.buffer);
            }
            if let Some(content) = contents.iter().find(|content| content.id == id) {
                return Some(content.buffer);
            }
            None
        };
        self.compose_resolved(&resolve, width, height, format, output)
    }

    fn compose_resolved<'a, F>(
        &self,
        resolve: &F,
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError>
    where
        F: Fn(SurfaceId) -> Option<PixelBuffer<'a>>,
    {
        let pixels = self.scene.compose_endpoint_with(
            None,
            resolve,
            width,
            height,
            format,
            output,
        )?;
        if let Some(point) = self.pointer {
            draw_pointer(
                output,
                width,
                height,
                format,
                point,
            );
        }
        Ok(pixels)
    }

    pub fn hit_test(&self, point: Point) -> Option<Hit> {
        self.scene.hit_test(point)
    }

    fn surface_dirty(&self, id: SurfaceId) -> bool {
        self.surfaces.iter().find(|surface| surface.id == id)
            .is_some_and(|surface| surface.dirty)
    }

    fn collect_surface_damage(
        &self,
        id: NodeId,
        parent_origin: Point,
        inherited_clip: Rect,
        switcher: Option<SwitcherComposition>,
        damage: &mut Vec<Rect>,
    ) {
        let Some(node) = self.scene.node(id) else { return };
        if !node.visible { return; }
        let geometry = switcher
            .filter(|layout| layout.node == id)
            .map_or(node.geometry, |layout| layout.target);
        let origin = Point {
            x: parent_origin.x.saturating_add(geometry.x),
            y: parent_origin.y.saturating_add(geometry.y),
        };
        let node_rect = Rect::new(origin.x, origin.y, geometry.width, geometry.height);
        let Some(mut subtree_clip) = intersect(inherited_clip, node_rect) else { return };
        if let Some(local_clip) = node.clip {
            let world_clip = Rect::new(
                origin.x.saturating_add(local_clip.x),
                origin.y.saturating_add(local_clip.y),
                local_clip.width,
                local_clip.height,
            );
            let Some(clip) = intersect(subtree_clip, world_clip) else { return };
            subtree_clip = clip;
        }
        if node.content.is_some_and(|surface| self.surface_dirty(surface)) {
            push_damage(damage, subtree_clip);
        }
        for &child in &node.children {
            self.collect_surface_damage(
                child, origin, subtree_clip, switcher, damage,
            );
        }
    }

    fn output_damage(
        &self,
        width: usize,
        height: usize,
        switcher: Option<SwitcherComposition>,
    ) -> Vec<Rect> {
        let canvas = Rect::new(
            0,
            0,
            u32::try_from(width).unwrap_or(u32::MAX),
            u32::try_from(height).unwrap_or(u32::MAX),
        );
        if self.scene_dirty {
            return vec![canvas];
        }
        let mut damage = Vec::new();
        for &root in &self.scene.roots {
            self.collect_surface_damage(
                root, Point::default(), canvas, switcher, &mut damage,
            );
        }
        damage
    }

    fn finish_damage(&mut self) {
        self.scene_dirty = false;
        for surface in &mut self.surfaces {
            surface.dirty = false;
        }
    }
}

/// Classic arrow drawn after scene composition, leaving application surfaces
/// untouched as the pointer moves.
fn draw_pointer(
    output: &mut [u8], width: usize, height: usize,
    format: vga::PixelFormat, point: Point,
) {
    let black = format.encode(0x0000_0000);
    let white = format.encode(0x00ff_ffff);
    let mut pixel = |x: i32, y: i32, color: u32| {
        if x < 0 || y < 0 || x >= width as i32 || y >= height as i32 { return; }
        let step = usize::from(format.bytes_per_pixel);
        let at = (y as usize * width + x as usize) * step;
        output[at..at + step].copy_from_slice(&color.to_le_bytes()[..step]);
    };
    for y in 0..14i32 {
        let edge = y / 2;
        for x in 0..=edge {
            let outline = x == 0 || x == edge || y == 13;
            pixel(point.x + x, point.y + y, if outline { black } else { white });
        }
    }
    for y in 10..18i32 {
        for x in 3..=5i32 {
            let outline = x == 3 || x == 5 || y == 17;
            pixel(point.x + x, point.y + y, if outline { black } else { white });
        }
    }
}

/// Event-loop-owned window policy and retained graphical state.
///
/// `Desktop` remains the personality-neutral scene and surface registry. This
/// layer names the persistent windows, owns keyboard focus, and decides
/// whether the output is presenting the desktop or granting one window the
/// fullscreen direct-scanout fast path.
#[derive(Debug)]
pub struct WindowManager {
    desktop: Desktop,
    composed: Vec<u8>,
    osd_pixels: Vec<u8>,
    osd_paint: Option<crate::kernel::osd::PaintList>,
    osd_rect: Option<Rect>,
    osd_geometry: Option<(usize, usize, vga::PixelFormat, bool)>,
    focused: Option<WindowId>,
    presentation: Presentation,
    modes: Vec<(WindowId, WindowMode)>,
    switcher_active: Option<EndpointId>,
    switcher_highlighted: Option<EndpointId>,
    switcher_node: Option<NodeId>,
    switcher_target: Option<Rect>,
}

impl WindowManager {
    pub fn new(initial: Presentation) -> Self {
        let focused = match initial {
            Presentation::Desktop => None,
            Presentation::Fullscreen(window) => Some(window),
        };
        let mut modes = Vec::new();
        if let Presentation::Fullscreen(window) = initial {
            modes.push((window, WindowMode::Fullscreen));
        }
        Self {
            desktop: Desktop::new(),
            composed: Vec::new(),
            osd_pixels: Vec::new(),
            osd_paint: None,
            osd_rect: None,
            osd_geometry: None,
            focused,
            presentation: initial,
            modes,
            switcher_active: None,
            switcher_highlighted: None,
            switcher_node: None,
            switcher_target: None,
        }
    }

    /// The primary-window mapping used until personalities expose more than
    /// one native top-level window.
    pub const fn primary_window(endpoint: EndpointId) -> WindowId {
        WindowId(endpoint.0 as u64)
    }

    pub const fn window_endpoint(window: WindowId) -> EndpointId {
        EndpointId(window.0 as u32)
    }

    pub fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    pub fn desktop_mut(&mut self) -> &mut Desktop {
        &mut self.desktop
    }

    /// Native fullscreen VGA bypasses composition. Keep the scene and process
    /// surfaces, but release output scratch storage while there is no sink.
    pub fn release_output_buffers(&mut self) {
        self.composed = Vec::new();
        self.osd_pixels = Vec::new();
        self.osd_geometry = None;
    }

    pub fn remove_endpoint(&mut self, endpoint: EndpointId) {
        if self.switcher_active == Some(endpoint) || self.switcher_highlighted == Some(endpoint) {
            self.finish_task_switcher();
        }
        self.desktop.remove_endpoint(endpoint);
        let window = Self::primary_window(endpoint);
        self.modes.retain(|(candidate, _)| *candidate != window);
        if self.focused == Some(window) {
            self.focused = None;
        }
    }

    pub fn compose<'a>(
        &'a mut self,
        contents: &[Content<'_>],
        width: usize,
        height: usize,
        format: vga::PixelFormat,
    ) -> Result<&'a mut Vec<u8>, ComposeError> {
        const OSD_ENDPOINT: EndpointId = EndpointId(u32::MAX);
        const OSD_SURFACE: SurfaceKey = SurfaceKey(u64::MAX);
        let Self { desktop, composed, osd_pixels, osd_rect, .. } = self;
        let system = if crate::kernel::osd::is_open()
            && let Some(id) = desktop.surface_id(OSD_ENDPOINT, OSD_SURFACE)
            && let Some(rect) = osd_rect
            && let Ok(buffer) = PixelBuffer::new(
                rect.width as usize,
                rect.height as usize,
                rect.width as usize * format.bytes_per_pixel as usize,
                format,
                osd_pixels,
            )
        {
            Some(Content { id, buffer })
        } else {
            None
        };
        desktop.compose_surfaces_with(contents, system, width, height, format, composed)?;
        desktop.finish_damage();
        Ok(composed)
    }

    pub fn compose_processes<'a, F>(
        &'a mut self,
        resolve_process: F,
        width: usize,
        height: usize,
        format: vga::PixelFormat,
    ) -> Result<ComposedFrame<'a>, ComposeError>
    where
        F: Fn(EndpointId, SurfaceKey) -> Option<PixelBuffer<'a>>,
    {
        const OSD_ENDPOINT: EndpointId = EndpointId(u32::MAX);
        const OSD_SURFACE: SurfaceKey = SurfaceKey(u64::MAX);
        let Self {
            desktop, composed, osd_pixels, osd_rect,
            switcher_active, switcher_highlighted, switcher_node, switcher_target, ..
        } = self;
        let osd = if crate::kernel::osd::is_open()
            && let Some(id) = desktop.surface_id(OSD_ENDPOINT, OSD_SURFACE)
            && let Some(rect) = osd_rect
            && let Ok(buffer) = PixelBuffer::new(
                rect.width as usize,
                rect.height as usize,
                rect.width as usize * format.bytes_per_pixel as usize,
                format,
                osd_pixels,
            )
        {
            Some(Content { id, buffer })
        } else {
            None
        };
        let resolve = |id| {
            if let Some(content) = osd.filter(|content| content.id == id) {
                return Some(content.buffer);
            }
            let surface = desktop.surfaces.iter().find(|surface| surface.id == id)?;
            resolve_process(surface.owner, surface.key)
        };
        let switcher = match (*switcher_active, *switcher_highlighted,
            *switcher_node, *switcher_target)
        {
            (Some(active), Some(highlighted), Some(node), Some(target)) =>
                Some(SwitcherComposition { active, highlighted, node, target }),
            _ => None,
        };
        let mut damage = desktop.output_damage(width, height, switcher);
        let required = width.checked_mul(height)
            .and_then(|n| n.checked_mul(usize::from(format.bytes_per_pixel)))
            .ok_or(ComposeError::Overflow)?;
        if composed.len() != required {
            damage.clear();
            damage.push(Rect::new(0, 0, width as u32, height as u32));
        }
        desktop.scene.compose_switcher_regions_with(
            &resolve, width, height, format, composed,
            SwitcherRegions { local: false, layout: switcher, damage: &damage, focused: desktop.focused() },
        )?;
        if !damage.is_empty()
            && let Some(point) = desktop.pointer
        {
            draw_pointer(composed, width, height, format, point);
        }
        desktop.finish_damage();
        Ok(ComposedFrame { pixels: composed, damage })
    }

    pub fn sync_osd(
        &mut self,
        width: usize,
        height: usize,
        scale_y: usize,
        format: vga::PixelFormat,
        sound: crate::kernel::osd::SoundView,
        resident: bool,
    ) {
        const OSD_ENDPOINT: EndpointId = EndpointId(u32::MAX);
        const OSD_SURFACE: SurfaceKey = SurfaceKey(u64::MAX);
        const OSD_PRESENTATION: PresentationKey = PresentationKey(u64::MAX);
        if width == 0 || height == 0 {
            return;
        }
        let geometry = (width, height, format, resident);
        let repaint = crate::kernel::osd::take_repaint_request();
        let open = crate::kernel::osd::is_open();
        let frontmost = self.desktop.bindings
            .iter()
            .find(|binding| {
                binding.endpoint == OSD_ENDPOINT && binding.key == OSD_PRESENTATION
            })
            .is_some_and(|binding| self.desktop.scene.roots.last() == Some(&binding.node));
        let redraw = repaint || self.osd_geometry != Some(geometry);
        if !redraw && (!open || frontmost) {
            return;
        }
        self.osd_geometry = Some(geometry);
        let step = format.bytes_per_pixel as usize;
        if redraw && open {
            self.osd_pixels.clear();
            self.osd_rect = crate::kernel::osd::window_size(width, height, scale_y, sound)
                .map(|(panel_width, panel_height)| {
                    if resident {
                        self.osd_paint = Some(crate::kernel::osd::paint_list(
                            panel_width, panel_height, width, height, scale_y, format, sound));
                    } else {
                        self.osd_pixels.resize(panel_width * panel_height * step, 0);
                        crate::kernel::osd::paint(
                            &mut self.osd_pixels,
                            panel_width * step,
                            panel_width,
                            panel_height,
                            width,
                            height,
                            scale_y,
                            format,
                            sound,
                        );
                    }
                    Rect::new(
                        ((width - panel_width) / 2) as i32,
                        ((height - panel_height) / 2) as i32,
                        panel_width as u32,
                        panel_height as u32,
                    )
                });
        }
        let rect = self.osd_rect.unwrap_or(Rect::new(0, 0, 1, 1));
        let surface = self.desktop.ensure_surface(OSD_ENDPOINT, OSD_SURFACE)
            .expect("create OSD surface");
        let node = self.desktop.ensure_node(
            OSD_ENDPOINT,
            OSD_PRESENTATION,
            rect,
        ).expect("create OSD presentation node");
        if redraw && open {
            self.desktop.damage_surface(OSD_ENDPOINT, OSD_SURFACE);
        }
        let visible = open && self.osd_rect.is_some();
        let structural = self.desktop.scene.node(node).is_none_or(|current| {
            current.geometry != rect
                || current.content != Some(surface)
                || current.visible != visible
        }) || !frontmost;
        if structural {
            let mut transaction = Transaction::new(OSD_ENDPOINT);
            transaction
                .set_geometry(node, rect)
                .attach(node, Some(surface))
                .set_visible(node, visible)
                .raise(node);
            self.desktop.commit(transaction).expect("commit OSD window");
        }
    }

    /// Present the task picker without changing execution focus. The active
    /// endpoint's existing window leaves the ordinary stack and runs live in
    /// the lower-right corner; no surface is duplicated. The browsed endpoint
    /// rises above it, followed by the rest of the retained stack. `sync_osd`
    /// subsequently keeps the picker itself frontmost.
    pub fn sync_task_switcher(
        &mut self,
        active: EndpointId,
        canvas_width: usize,
        canvas_height: usize,
    ) {
        let highlighted = crate::kernel::osd::picker_preview_endpoint();
        self.sync_task_switcher_preview(active, highlighted, canvas_width, canvas_height);
    }

    fn sync_task_switcher_preview(
        &mut self,
        active: EndpointId,
        highlighted: Option<EndpointId>,
        canvas_width: usize,
        canvas_height: usize,
    ) {
        let Some(highlighted) = highlighted else {
            self.finish_task_switcher();
            return;
        };
        let node = if self.switcher_active == Some(active) { self.switcher_node } else { None }
            .or_else(|| {
            self.desktop.scene.roots.iter().rev().find_map(|&root| {
                self.desktop.scene.node(root)
                    .is_some_and(|node| node.owner == active && node.visible)
                    .then_some(root)
            })
        });
        let Some(node) = node else { return };
        let source = self.desktop.scene.node(node).expect("live switcher node").geometry;
        if canvas_width == 0 || canvas_height == 0 || source.width == 0 || source.height == 0 {
            return;
        }
        let max_width = (canvas_width / 3).max(1);
        let max_height = (canvas_height / 3).max(1);
        let mut live_width = max_width;
        let mut live_height = (u64::from(source.height) * live_width as u64
            / u64::from(source.width)).max(1) as usize;
        if live_height > max_height {
            live_height = max_height;
            live_width = (u64::from(source.width) * live_height as u64
                / u64::from(source.height)).max(1) as usize;
        }
        let margin = (canvas_width.min(canvas_height) / 40).max(6);
        let target = Rect::new(
            canvas_width.saturating_sub(live_width + margin) as i32,
            canvas_height.saturating_sub(live_height + margin) as i32,
            live_width as u32,
            live_height as u32,
        );
        let highlight_changed = self.switcher_highlighted != Some(highlighted);
        let layout_changed = self.switcher_active != Some(active)
            || self.switcher_node != Some(node)
            || self.switcher_target != Some(target);
        self.switcher_active = Some(active);
        self.switcher_highlighted = Some(highlighted);
        self.switcher_node = Some(node);
        self.switcher_target = Some(target);
        if layout_changed || highlight_changed {
            self.desktop.damage_scene();
        }
    }

    /// Restore the active window before an actual execution/display handoff.
    pub fn finish_task_switcher(&mut self) {
        let Some(_) = self.switcher_active.take() else { return };
        self.switcher_target = None;
        self.switcher_highlighted = None;
        self.switcher_node = None;
        self.desktop.damage_scene();
    }

    pub fn presentation(&self) -> Presentation {
        self.presentation
    }

    pub fn uses_desktop(&self) -> bool {
        matches!(self.presentation, Presentation::Desktop)
    }

    pub fn focused(&self) -> Option<WindowId> {
        self.focused
    }

    pub fn mode(&self, window: WindowId) -> WindowMode {
        self.modes
            .iter()
            .find_map(|&(candidate, mode)| (candidate == window).then_some(mode))
            .unwrap_or(WindowMode::Windowed)
    }

    fn remember_mode(&mut self, window: WindowId, mode: WindowMode) {
        if let Some((_, saved)) = self.modes.iter_mut().find(|(candidate, _)| *candidate == window) {
            *saved = mode;
        } else {
            self.modes.push((window, mode));
        }
    }

    pub fn focus(&mut self, window: WindowId) -> bool {
        let changed = self.focused != Some(window);
        if !self.modes.iter().any(|(candidate, _)| *candidate == window) {
            self.modes.push((window, WindowMode::Windowed));
        }
        self.focused = Some(window);
        self.desktop.focus(Self::window_endpoint(window));
        changed
    }

    /// A freshly-created child has no saved policy yet, so give it the mode
    /// of the process whose execution identity it continues.
    pub fn inherit_mode(&mut self, parent: WindowId, child: WindowId) {
        let mode = self.mode(parent);
        self.remember_mode(child, mode);
    }

    pub fn inherit_mode_if_unset(&mut self, parent: WindowId, child: WindowId) {
        if !self.modes.iter().any(|&(w, _)| w == child) {
            self.inherit_mode(parent, child);
        }
    }

    /// Selecting a window restores the presentation mode it had when focus
    /// last left it. Selection does not itself change that retained policy.
    pub fn select_window(&mut self, window: WindowId) -> bool {
        let presentation = match self.mode(window) {
            WindowMode::Windowed => Presentation::Desktop,
            WindowMode::Fullscreen => Presentation::Fullscreen(window),
        };
        let changed = self.presentation != presentation || self.focused != Some(window);
        if self.presentation != presentation {
            self.desktop.damage_scene();
        }
        self.presentation = presentation;
        self.focus(window);
        changed
    }

    pub fn enter_fullscreen(&mut self, window: WindowId) {
        if self.presentation != Presentation::Fullscreen(window) {
            self.desktop.damage_scene();
        }
        self.remember_mode(window, WindowMode::Fullscreen);
        self.focus(window);
        self.presentation = Presentation::Fullscreen(window);
    }

    pub fn enter_windowed(&mut self, window: WindowId) {
        if self.presentation != Presentation::Desktop {
            self.desktop.damage_scene();
        }
        self.remember_mode(window, WindowMode::Windowed);
        self.focus(window);
        self.presentation = Presentation::Desktop;
    }

    pub fn toggle_presentation(&mut self, window: WindowId) -> WindowMode {
        match self.mode(window) {
            WindowMode::Windowed => {
                self.enter_fullscreen(window);
                WindowMode::Fullscreen
            }
            WindowMode::Fullscreen => {
                self.enter_windowed(window);
                WindowMode::Windowed
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Operation {
    SetGeometry(NodeId, Rect),
    SetClip(NodeId, Option<Rect>),
    SetInput(NodeId, InputRegion),
    Attach(NodeId, Option<SurfaceId>),
    SetVisible(NodeId, bool),
    SetOpacity(NodeId, u8),
    Reparent(NodeId, Option<NodeId>),
    Raise(NodeId),
    Destroy(NodeId),
}

/// State changes issued by one personality endpoint.
#[derive(Clone, Debug)]
pub struct Transaction {
    owner: EndpointId,
    operations: Vec<Operation>,
}

impl Transaction {
    pub fn new(owner: EndpointId) -> Self {
        Self {
            owner,
            operations: Vec::new(),
        }
    }

    pub fn set_geometry(&mut self, node: NodeId, geometry: Rect) -> &mut Self {
        self.operations.push(Operation::SetGeometry(node, geometry));
        self
    }

    pub fn set_clip(&mut self, node: NodeId, clip: Option<Rect>) -> &mut Self {
        self.operations.push(Operation::SetClip(node, clip));
        self
    }

    pub fn set_input(&mut self, node: NodeId, input: InputRegion) -> &mut Self {
        self.operations.push(Operation::SetInput(node, input));
        self
    }

    pub fn attach(&mut self, node: NodeId, content: Option<SurfaceId>) -> &mut Self {
        self.operations.push(Operation::Attach(node, content));
        self
    }

    pub fn set_visible(&mut self, node: NodeId, visible: bool) -> &mut Self {
        self.operations.push(Operation::SetVisible(node, visible));
        self
    }

    pub fn set_opacity(&mut self, node: NodeId, opacity: u8) -> &mut Self {
        self.operations.push(Operation::SetOpacity(node, opacity));
        self
    }

    pub fn reparent(&mut self, node: NodeId, parent: Option<NodeId>) -> &mut Self {
        self.operations.push(Operation::Reparent(node, parent));
        self
    }

    pub fn raise(&mut self, node: NodeId) -> &mut Self {
        self.operations.push(Operation::Raise(node));
        self
    }

    pub fn destroy(&mut self, node: NodeId) -> &mut Self {
        self.operations.push(Operation::Destroy(node));
        self
    }
}

impl Scene {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an invisible node.  Cross-endpoint parenting is excluded from
    /// this first capability boundary; an embedding protocol can later grant
    /// it explicitly instead of making it ambient authority.
    pub fn create(
        &mut self,
        owner: EndpointId,
        parent: Option<NodeId>,
        geometry: Rect,
    ) -> Result<NodeId, SceneError> {
        if let Some(parent_id) = parent {
            let parent_node = self
                .node(parent_id)
                .ok_or(SceneError::InvalidParent(parent_id))?;
            if parent_node.owner != owner {
                return Err(SceneError::NotOwner(parent_id));
            }
        }

        let slot_index = self.slots.iter().position(|slot| slot.node.is_none());
        let id = if let Some(index) = slot_index {
            NodeId {
                slot: index as u32,
                generation: self.slots[index].generation,
            }
        } else {
            let id = NodeId {
                slot: self.slots.len() as u32,
                generation: 1,
            };
            self.slots.push(Slot {
                generation: 1,
                node: None,
            });
            id
        };
        self.slots[id.slot as usize].node = Some(Node {
            owner,
            parent,
            geometry,
            clip: None,
            input: InputRegion::Bounds,
            content: None,
            visible: false,
            opacity: u8::MAX,
            children: Vec::new(),
        });
        self.insert_into_parent(id, parent);
        Ok(id)
    }

    pub fn node(&self, id: NodeId) -> Option<&Node> {
        let slot = self.slots.get(id.slot as usize)?;
        (slot.generation == id.generation)
            .then_some(slot.node.as_ref())
            .flatten()
    }

    /// Apply all state changes or none.  The clone is intentionally simple;
    /// validation can later be made journal-based without changing semantics.
    pub fn commit(&mut self, transaction: Transaction) -> Result<(), SceneError> {
        let mut candidate = self.clone();
        for operation in transaction.operations {
            candidate.apply(transaction.owner, operation)?;
        }
        *self = candidate;
        Ok(())
    }

    /// Find the frontmost input node at output coordinates.
    pub fn hit_test(&self, point: Point) -> Option<Hit> {
        self.hit_test_endpoint(None, point)
    }

    /// Move every top-level window owned by one endpoint to the front while
    /// preserving the endpoint's internal root order.
    fn raise_endpoint(&mut self, endpoint: EndpointId) {
        let mut index = 0usize;
        let mut remaining = self.roots.len();
        while index < remaining {
            let id = self.roots[index];
            if self.node(id).is_some_and(|node| node.owner == endpoint) {
                self.roots.remove(index);
                self.roots.push(id);
                remaining -= 1;
            } else {
                index += 1;
            }
        }
    }

    fn hit_test_endpoint(&self, endpoint: Option<EndpointId>, point: Point) -> Option<Hit> {
        for &root in self.roots.iter().rev() {
            if endpoint
                .is_some_and(|active| self.node(root).is_none_or(|node| node.owner != active))
            {
                continue;
            }
            if let Some(hit) = self.hit_node(root, point) {
                return Some(hit);
            }
        }
        None
    }

    /// Composite visible content back-to-front into one packed output-format shadow.
    ///
    /// Content buffers remain producer-owned packed pixels. Geometry,
    /// clipping, stacking, scaling, and global opacity are scene mechanisms.
    /// Personality content keeps its own paint semantics; the window manager
    /// adds a focus frame when composing the desktop.
    pub fn compose(
        &self,
        contents: &[Content<'_>],
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError> {
        self.compose_endpoint(None, contents, width, height, format, output)
    }

    fn compose_endpoint(
        &self,
        endpoint: Option<EndpointId>,
        contents: &[Content<'_>],
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError> {
        let resolve = |id| {
            contents
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| entry.buffer)
        };
        self.compose_endpoint_with(endpoint, &resolve, width, height, format, output)
    }

    fn compose_endpoint_with<'a, F>(
        &self,
        endpoint: Option<EndpointId>,
        resolve: &F,
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
    ) -> Result<usize, ComposeError>
    where
        F: Fn(SurfaceId) -> Option<PixelBuffer<'a>>,
    {
        if !valid_format(format) {
            return Err(ComposeError::InvalidOutputFormat);
        }
        let len = width.checked_mul(height)
            .and_then(|n| n.checked_mul(usize::from(format.bytes_per_pixel)))
            .ok_or(ComposeError::Overflow)?;
        output.clear();
        output.resize(len, 0);
        let output_clip = Rect::new(
            0,
            0,
            u32::try_from(width).unwrap_or(u32::MAX),
            u32::try_from(height).unwrap_or(u32::MAX),
        );
        let target = Target {
            local: false,
            width,
            height,
            format,
            pixels: output,
        };
        let mut target = target;
        for &root in &self.roots {
            if endpoint
                .is_some_and(|active| self.node(root).is_none_or(|node| node.owner != active))
            {
                continue;
            }
            self.compose_node(root, Point::default(), output_clip, None, resolve, &mut target);
        }
        Ok(width.saturating_mul(height))
    }

    fn compose_switcher_regions_with<'a, F>(
        &self,
        resolve: &F,
        width: usize,
        height: usize,
        format: vga::PixelFormat,
        output: &mut Vec<u8>,
        regions: SwitcherRegions<'_>,
    ) -> Result<usize, ComposeError>
    where
        F: Fn(SurfaceId) -> Option<PixelBuffer<'a>>,
    {
        let SwitcherRegions { local, layout: switcher, damage, focused } = regions;
        if !valid_format(format) {
            return Err(ComposeError::InvalidOutputFormat);
        }
        let len = width.checked_mul(height)
            .and_then(|n| n.checked_mul(usize::from(format.bytes_per_pixel)))
            .ok_or(ComposeError::Overflow)?;
        let canvas = Rect::new(0, 0, u32::try_from(width).unwrap_or(u32::MAX),
            u32::try_from(height).unwrap_or(u32::MAX));
        if output.len() != len {
            output.clear();
            output.resize(len, 0);
        }
        let target = Target { local, width, height, format, pixels: output };
        let mut target = target;
        let mut compose_clip = |clip: Rect| {
            let Some(clip) = intersect(canvas, clip) else { return };
            clear_rect(&mut target, clip);
            if let Some(layout) = switcher {
                const SYSTEM_ENDPOINT: EndpointId = EndpointId(u32::MAX);
                for &root in &self.roots {
                    let Some(node) = self.node(root) else { continue };
                    if root == layout.node || node.owner == layout.highlighted
                        || node.owner == SYSTEM_ENDPOINT
                    { continue; }
                    self.compose_window_root(root, clip, None, focused, resolve, &mut target);
                }
                if layout.highlighted != layout.active {
                    for &root in &self.roots {
                        if self.node(root).is_some_and(|node| node.owner == layout.highlighted) {
                            self.compose_window_root(root, clip, None, focused, resolve,
                                &mut target);
                        }
                    }
                }
                // Keep the running task's live thumbnail above the selected
                // retained window. Drawing it first lets a large/fullscreen
                // preview cover the lower-right corner and makes the running
                // program appear to vanish from the switcher.
                self.compose_window_root(layout.node, clip, Some(layout.target), focused,
                    resolve, &mut target);
                for &root in &self.roots {
                    if self.node(root).is_some_and(|node| node.owner == SYSTEM_ENDPOINT) {
                        self.compose_window_root(root, clip, None, focused, resolve, &mut target);
                    }
                }
            } else {
                for &root in &self.roots {
                    self.compose_window_root(root, clip, None, focused, resolve, &mut target);
                }
            }
        };
        for &clip in damage {
            compose_clip(clip);
        }
        Ok(damage.iter().map(|rect| rect.width as usize * rect.height as usize).sum())
    }

    fn apply(&mut self, owner: EndpointId, operation: Operation) -> Result<(), SceneError> {
        match operation {
            Operation::SetGeometry(id, geometry) => self.owned_mut(owner, id)?.geometry = geometry,
            Operation::SetClip(id, clip) => self.owned_mut(owner, id)?.clip = clip,
            Operation::SetInput(id, input) => self.owned_mut(owner, id)?.input = input,
            Operation::Attach(id, content) => self.owned_mut(owner, id)?.content = content,
            Operation::SetVisible(id, visible) => self.owned_mut(owner, id)?.visible = visible,
            Operation::SetOpacity(id, opacity) => self.owned_mut(owner, id)?.opacity = opacity,
            Operation::Reparent(id, parent) => self.reparent(owner, id, parent)?,
            Operation::Raise(id) => self.raise_owned(owner, id)?,
            Operation::Destroy(id) => {
                self.owned(owner, id)?;
                self.destroy_subtree(id);
            }
        }
        Ok(())
    }

    fn owned(&self, owner: EndpointId, id: NodeId) -> Result<&Node, SceneError> {
        let node = self.node(id).ok_or(SceneError::StaleNode(id))?;
        if node.owner != owner {
            return Err(SceneError::NotOwner(id));
        }
        Ok(node)
    }

    fn owned_mut(&mut self, owner: EndpointId, id: NodeId) -> Result<&mut Node, SceneError> {
        self.owned(owner, id)?;
        Ok(self.slots[id.slot as usize]
            .node
            .as_mut()
            .expect("validated node"))
    }

    fn insert_into_parent(&mut self, id: NodeId, parent: Option<NodeId>) {
        if let Some(parent) = parent {
            self.slots[parent.slot as usize]
                .node
                .as_mut()
                .expect("validated parent")
                .children
                .push(id);
        } else {
            self.roots.push(id);
        }
    }

    fn remove_from_parent(&mut self, id: NodeId, parent: Option<NodeId>) {
        let siblings = if let Some(parent) = parent {
            &mut self.slots[parent.slot as usize]
                .node
                .as_mut()
                .expect("live parent")
                .children
        } else {
            &mut self.roots
        };
        if let Some(index) = siblings.iter().position(|&sibling| sibling == id) {
            siblings.remove(index);
        }
    }

    fn reparent(
        &mut self,
        owner: EndpointId,
        id: NodeId,
        parent: Option<NodeId>,
    ) -> Result<(), SceneError> {
        let old_parent = self.owned(owner, id)?.parent;
        if old_parent == parent {
            return Ok(());
        }
        let mut cursor = parent;
        while let Some(candidate) = cursor {
            if candidate == id {
                return Err(SceneError::Cycle);
            }
            let candidate_node = self
                .node(candidate)
                .ok_or(SceneError::InvalidParent(candidate))?;
            if candidate_node.owner != owner {
                return Err(SceneError::NotOwner(candidate));
            }
            cursor = candidate_node.parent;
        }
        self.remove_from_parent(id, old_parent);
        self.slots[id.slot as usize]
            .node
            .as_mut()
            .expect("live node")
            .parent = parent;
        self.insert_into_parent(id, parent);
        Ok(())
    }

    fn raise_owned(&mut self, owner: EndpointId, id: NodeId) -> Result<(), SceneError> {
        let parent = self.owned(owner, id)?.parent;
        self.remove_from_parent(id, parent);
        self.insert_into_parent(id, parent);
        Ok(())
    }

    fn destroy_subtree(&mut self, id: NodeId) {
        let (parent, children) = {
            let node = self.node(id).expect("live subtree node");
            (node.parent, node.children.clone())
        };
        self.remove_from_parent(id, parent);
        for child in children {
            self.destroy_subtree_detached(child);
        }
        self.retire(id);
    }

    fn destroy_subtree_detached(&mut self, id: NodeId) {
        let children = self.node(id).expect("live subtree node").children.clone();
        for child in children {
            self.destroy_subtree_detached(child);
        }
        self.retire(id);
    }

    fn retire(&mut self, id: NodeId) {
        let slot = &mut self.slots[id.slot as usize];
        slot.node = None;
        slot.generation = slot.generation.wrapping_add(1).max(1);
    }

    fn hit_node(&self, id: NodeId, parent_point: Point) -> Option<Hit> {
        let node = self.node(id)?;
        if !node.visible {
            return None;
        }
        let local = Point {
            x: parent_point.x.saturating_sub(node.geometry.x),
            y: parent_point.y.saturating_sub(node.geometry.y),
        };
        if node.clip.is_some_and(|clip| !clip.contains(local)) {
            return None;
        }
        for &child in node.children.iter().rev() {
            if let Some(hit) = self.hit_node(child, local) {
                return Some(hit);
            }
        }
        let size = Size {
            width: node.geometry.width,
            height: node.geometry.height,
        };
        node.input.contains(local, size).then_some(Hit {
            node: id,
            endpoint: node.owner,
            local,
        })
    }

    fn compose_window_root<'a, F>(
        &self,
        id: NodeId,
        clip: Rect,
        geometry: Option<Rect>,
        focused: Option<EndpointId>,
        resolve: &F,
        target: &mut Target<'_>,
    )
    where
        F: Fn(SurfaceId) -> Option<PixelBuffer<'a>>,
    {
        let Some(node) = self.node(id) else { return };
        let frame = geometry.unwrap_or(node.geometry);
        self.compose_node(id, Point::default(), clip, geometry, resolve, target);
        if node.visible && node.content.is_some() && node.owner != EndpointId(u32::MAX) {
            draw_window_frame(target, frame, clip, focused == Some(node.owner));
        }
    }

    fn compose_node<'a, F>(
        &self,
        id: NodeId,
        parent_origin: Point,
        inherited_clip: Rect,
        geometry: Option<Rect>,
        resolve: &F,
        target: &mut Target<'_>,
    )
    where
        F: Fn(SurfaceId) -> Option<PixelBuffer<'a>>,
    {
        let Some(node) = self.node(id) else { return };
        if !node.visible {
            return;
        }
        let geometry = geometry.unwrap_or(node.geometry);
        let origin = Point {
            x: parent_origin.x.saturating_add(geometry.x),
            y: parent_origin.y.saturating_add(geometry.y),
        };
        let node_rect = Rect::new(
            origin.x,
            origin.y,
            geometry.width,
            geometry.height,
        );
        let mut subtree_clip = inherited_clip;
        if let Some(local_clip) = node.clip {
            let world_clip = Rect::new(
                origin.x.saturating_add(local_clip.x),
                origin.y.saturating_add(local_clip.y),
                local_clip.width,
                local_clip.height,
            );
            let Some(clip) = intersect(subtree_clip, world_clip) else {
                return;
            };
            subtree_clip = clip;
        }
        if node.opacity != 0
            && let Some(content) = node.content
            && let Some(source) = resolve(content)
        {
            blit_scaled(source, node_rect, subtree_clip, node.opacity, target);
        }
        for &child in &node.children {
            self.compose_node(child, origin, subtree_clip, None, resolve, target);
        }
    }
}

struct Target<'a> {
    local: bool,
    width: usize,
    height: usize,
    format: vga::PixelFormat,
    pixels: &'a mut [u8],
}

fn fill_color_rect(target: &mut Target<'_>, rect: Rect, clip: Rect, rgb: u32) {
    let canvas = Rect::new(0, 0, target.width as u32, target.height as u32);
    let Some(draw) = intersect(rect, clip).and_then(|rect| intersect(rect, canvas)) else { return };
    let encoded = target.format.encode(rgb);
    for y in draw.y as usize..draw.y as usize + draw.height as usize {
        if target.local { crate::kernel::media::checkpoint(); }
        for x in draw.x as usize..draw.x as usize + draw.width as usize {
            write_encoded_target(target, x, y, encoded);
        }
    }
}

fn draw_window_frame(target: &mut Target<'_>, rect: Rect, clip: Rect, active: bool) {
    if rect.width < 32 || rect.height < 24 { return; }
    let border = if active { 0x57b9f4 } else { 0x70849a };
    for (inset, color) in [(0, 0x152536), (1, border)] {
        let x = rect.x.saturating_add(inset);
        let y = rect.y.saturating_add(inset);
        let w = rect.width - 2 * inset as u32;
        let h = rect.height - 2 * inset as u32;
        fill_color_rect(target, Rect::new(x, y, w, 1), clip, color);
        fill_color_rect(target, Rect::new(x, y.saturating_add(h as i32 - 1), w, 1), clip, color);
        fill_color_rect(target, Rect::new(x, y, 1, h), clip, color);
        fill_color_rect(target, Rect::new(x.saturating_add(w as i32 - 1), y, 1, h), clip, color);
    }
}

fn clear_rect(target: &mut Target<'_>, rect: Rect) {
    let x = rect.x.max(0) as usize;
    let y = rect.y.max(0) as usize;
    let right = (i64::from(rect.x) + i64::from(rect.width))
        .clamp(0, target.width as i64) as usize;
    let bottom = (i64::from(rect.y) + i64::from(rect.height))
        .clamp(0, target.height as i64) as usize;
    if x >= right || y >= bottom { return; }
    for row in y..bottom {
        if target.local { crate::kernel::media::checkpoint(); }
        let step = usize::from(target.format.bytes_per_pixel);
        let start = (row * target.width + x) * step;
        let end = (row * target.width + right) * step;
        target.pixels[start..end].fill(0);
    }
}

fn valid_format(format: vga::PixelFormat) -> bool {
    vga::PixelFormat::from_rgb(
        format.bytes_per_pixel,
        [
            format.red_pos,
            format.red_size,
            format.green_pos,
            format.green_size,
            format.blue_pos,
            format.blue_size,
        ],
    ) == Some(format)
}

fn intersect(a: Rect, b: Rect) -> Option<Rect> {
    let left = i64::from(a.x).max(i64::from(b.x));
    let top = i64::from(a.y).max(i64::from(b.y));
    let right = (i64::from(a.x) + i64::from(a.width)).min(i64::from(b.x) + i64::from(b.width));
    let bottom = (i64::from(a.y) + i64::from(a.height)).min(i64::from(b.y) + i64::from(b.height));
    if right <= left || bottom <= top {
        return None;
    }
    Some(Rect::new(
        left as i32,
        top as i32,
        (right - left) as u32,
        (bottom - top) as u32,
    ))
}

fn push_damage(regions: &mut Vec<Rect>, mut rect: Rect) {
    if rect.width == 0 || rect.height == 0 { return; }
    // Coalesce only when the union is itself rectangular. Bounding arbitrary
    // overlaps would repaint clean pixels and defeat region-limited output.
    let mut i = 0;
    while i < regions.len() {
        let other = regions[i];
        let rect_right = i64::from(rect.x) + i64::from(rect.width);
        let rect_bottom = i64::from(rect.y) + i64::from(rect.height);
        let other_right = i64::from(other.x) + i64::from(other.width);
        let other_bottom = i64::from(other.y) + i64::from(other.height);
        let rect_contains = rect.x <= other.x && rect.y <= other.y
            && rect_right >= other_right && rect_bottom >= other_bottom;
        let other_contains = other.x <= rect.x && other.y <= rect.y
            && other_right >= rect_right && other_bottom >= rect_bottom;
        if rect_contains {
            regions.remove(i);
            i = 0;
            continue;
        }
        if other_contains {
            return;
        }
        let same_columns = rect.x == other.x && rect.width == other.width
            && i64::from(rect.y) <= other_bottom && i64::from(other.y) <= rect_bottom;
        let same_rows = rect.y == other.y && rect.height == other.height
            && i64::from(rect.x) <= other_right && i64::from(other.x) <= rect_right;
        if same_columns || same_rows {
            let left = rect.x.min(other.x);
            let top = rect.y.min(other.y);
            let right = rect_right.max(other_right);
            let bottom = rect_bottom.max(other_bottom);
            rect = Rect::new(
                left,
                top,
                (right - i64::from(left)) as u32,
                (bottom - i64::from(top)) as u32,
            );
            regions.remove(i);
            i = 0;
        } else {
            i += 1;
        }
    }
    regions.push(rect);
}

#[optimize(speed)]
fn read_encoded(buffer: PixelBuffer<'_>, x: usize, y: usize) -> u32 {
    let step = buffer.format.bytes_per_pixel as usize;
    let offset = y * buffer.stride + x * step;
    let bytes = &buffer.pixels[offset..offset + step];
    match step {
        1 => u32::from(bytes[0]),
        2 => u32::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        3 => u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16,
        4 => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        _ => unreachable!("validated pixel format"),
    }
}

#[optimize(speed)]
fn read_pixel(buffer: PixelBuffer<'_>, x: usize, y: usize) -> u32 {
    let raw = read_encoded(buffer, x, y);
    if buffer.format.is_native() {
        return raw & 0x00FF_FFFF;
    }
    let channel = |position: u8, size: u8| -> u32 {
        let mask = (1u32 << size) - 1;
        (raw >> position & mask) * 255 / mask
    };
    channel(buffer.format.red_pos, buffer.format.red_size) << 16
        | channel(buffer.format.green_pos, buffer.format.green_size) << 8
        | channel(buffer.format.blue_pos, buffer.format.blue_size)
}

#[optimize(speed)]
fn read_target(target: &Target<'_>, x: usize, y: usize) -> u32 {
    let step = usize::from(target.format.bytes_per_pixel);
    let at = (y * target.width + x) * step;
    let mut bytes = [0u8; 4];
    bytes[..step].copy_from_slice(&target.pixels[at..at + step]);
    let raw = u32::from_le_bytes(bytes);
    if target.format.is_native() { return raw & 0x00ff_ffff; }
    let channel = |position: u8, size: u8| -> u32 {
        let mask = (1u32 << size) - 1;
        (raw >> position & mask) * 255 / mask
    };
    channel(target.format.red_pos, target.format.red_size) << 16
        | channel(target.format.green_pos, target.format.green_size) << 8
        | channel(target.format.blue_pos, target.format.blue_size)
}

#[optimize(speed)]
fn write_target(target: &mut Target<'_>, x: usize, y: usize, rgb: u32) {
    write_encoded_target(target, x, y, target.format.encode(rgb));
}

#[inline]
fn write_encoded_target(target: &mut Target<'_>, x: usize, y: usize, pixel: u32) {
    let step = usize::from(target.format.bytes_per_pixel);
    let at = (y * target.width + x) * step;
    target.pixels[at..at + step].copy_from_slice(&pixel.to_le_bytes()[..step]);
}

#[optimize(speed)]
fn blend(source: u32, destination: u32, opacity: u8) -> u32 {
    let alpha = u32::from(opacity);
    let inverse = 255 - alpha;
    let channel = |shift: u32| {
        ((((source >> shift) & 0xff) * alpha + ((destination >> shift) & 0xff) * inverse + 127)
            / 255)
            << shift
    };
    channel(16) | channel(8) | channel(0)
}

#[optimize(speed)]
fn blit_scaled(
    source: PixelBuffer<'_>,
    destination: Rect,
    clip: Rect,
    opacity: u8,
    target: &mut Target<'_>,
) {
    if target.local {
        blit_scaled_local(source, destination, clip, opacity, target);
        return;
    }
    // Profiling remains on the BSP; only the pixel loops cross cores.
    if source.width == 0 || source.height == 0 || destination.width == 0 || destination.height == 0 { return; }
    let canvas = Rect::new(0, 0, target.width as u32, target.height as u32);
    let Some(draw) = intersect(destination, clip).and_then(|r| intersect(r, canvas)) else { return };
    let unscaled = source.width == destination.width as usize && source.height == destination.height as usize;
    let path = if opacity == u8::MAX && unscaled {
        if source.format == target.format { crate::kernel::osd_profile::Blit::Packed }
        else { crate::kernel::osd_profile::Blit::Convert }
    } else { crate::kernel::osd_profile::Blit::Scale };
    crate::kernel::osd_profile::blit(path, source.width, source.height,
        draw.width as usize * draw.height as usize);
    // Surface pixels and the composition target are resident kernel storage.
    // Join before resolving another surface or mutating the retained scene.
    crate::kernel::media::graphics(|| {
        blit_scaled_local(source, destination, clip, opacity, target);
    });
}

#[optimize(speed)]
fn blit_scaled_local(
    source: PixelBuffer<'_>, destination: Rect, clip: Rect,
    opacity: u8, target: &mut Target<'_>,
) {
    if source.width == 0 || source.height == 0 || destination.width == 0 || destination.height == 0
    {
        return;
    }
    let Some(draw) = intersect(destination, clip) else {
        return;
    };
    let left = usize::try_from(draw.x).unwrap_or(0).min(target.width);
    let top = usize::try_from(draw.y).unwrap_or(0).min(target.height);
    let right = usize::try_from(i64::from(draw.x) + i64::from(draw.width))
        .unwrap_or(0)
        .min(target.width);
    let bottom = usize::try_from(i64::from(draw.y) + i64::from(draw.height))
        .unwrap_or(0)
        .min(target.height);
    if left >= right || top >= bottom { return; }
    // Clipping only changes the source offset and row length. The encoded
    // pixel bits already match the output, so never decode/re-encode them.
    if opacity == u8::MAX
        && source.format == target.format
        && source.width == destination.width as usize
        && source.height == destination.height as usize
    {
        let sx = (left as i64 - i64::from(destination.x)) as usize;
        let sy = (top as i64 - i64::from(destination.y)) as usize;
        let width = right - left;
        for y in top..bottom {
            crate::kernel::media::checkpoint();
            let row = sy + y - top;
            let step = usize::from(target.format.bytes_per_pixel);
            let target_start = (y * target.width + left) * step;
            let output = &mut target.pixels[target_start..target_start + width * step];
            let start = row * source.stride + sx * step;
            output.copy_from_slice(&source.pixels[start..start + width * step]);
        }
        return;
    }
    // An opaque unscaled source only needs format conversion.
    if opacity == u8::MAX
        && source.width == destination.width as usize
        && source.height == destination.height as usize
    {
        let ox = destination.x;
        let oy = destination.y;
        for y in top..bottom {
            crate::kernel::media::checkpoint();
            for x in left..right {
                let sx = (x as i64 - i64::from(ox)) as usize;
                let sy = (y as i64 - i64::from(oy)) as usize;
                write_target(target, x, y, read_pixel(source, sx, sy));
            }
        }
        return;
    }
    for y in top..bottom {
        crate::kernel::media::checkpoint();
        let local_y = i64::try_from(y).unwrap_or(i64::MAX) - i64::from(destination.y);
        let source_y = (local_y as u64 * source.height as u64 / u64::from(destination.height))
            .min(source.height as u64 - 1) as usize;
        for x in left..right {
            let local_x = i64::try_from(x).unwrap_or(i64::MAX) - i64::from(destination.x);
            let source_x = (local_x as u64 * source.width as u64 / u64::from(destination.width))
                .min(source.width as u64 - 1) as usize;
            if opacity == u8::MAX && source.format == target.format {
                write_encoded_target(target, x, y, read_encoded(source, source_x, source_y));
                continue;
            }
            let source_rgb = read_pixel(source, source_x, source_y);
            let rgb = if opacity == u8::MAX {
                source_rgb
            } else {
                blend(source_rgb, read_target(target, x, y), opacity)
            };
            write_target(target, x, y, rgb);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const WINDOWS: EndpointId = EndpointId(1);
    const OS2: EndpointId = EndpointId(2);

    fn show(scene: &mut Scene, owner: EndpointId, node: NodeId) {
        let mut transaction = Transaction::new(owner);
        transaction.set_visible(node, true);
        scene.commit(transaction).unwrap();
    }

    fn native_pixels(output: &[u8]) -> Vec<u32> {
        output.chunks_exact(4).map(|p| u32::from_le_bytes(p.try_into().unwrap())).collect()
    }

    #[test]
    fn frontmost_child_receives_local_input() {
        let mut scene = Scene::new();
        let root = scene
            .create(WINDOWS, None, Rect::new(10, 20, 200, 100))
            .unwrap();
        let back = scene
            .create(WINDOWS, Some(root), Rect::new(5, 6, 40, 30))
            .unwrap();
        let front = scene
            .create(WINDOWS, Some(root), Rect::new(8, 9, 40, 30))
            .unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .set_visible(root, true)
            .set_visible(back, true)
            .set_visible(front, true);
        scene.commit(transaction).unwrap();

        assert_eq!(
            scene.hit_test(Point { x: 20, y: 31 }),
            Some(Hit {
                node: front,
                endpoint: WINDOWS,
                local: Point { x: 2, y: 2 },
            })
        );
    }

    #[test]
    fn clip_and_input_regions_are_distinct() {
        let mut scene = Scene::new();
        let root = scene
            .create(WINDOWS, None, Rect::new(0, 0, 100, 100))
            .unwrap();
        let child = scene
            .create(WINDOWS, Some(root), Rect::new(50, 0, 100, 100))
            .unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .set_visible(root, true)
            .set_visible(child, true)
            .set_clip(root, Some(Rect::new(0, 0, 60, 100)))
            .set_input(child, InputRegion::Rects(vec![Rect::new(0, 0, 20, 20)]));
        scene.commit(transaction).unwrap();

        assert_eq!(
            scene.hit_test(Point { x: 55, y: 5 }).map(|hit| hit.node),
            Some(child)
        );
        assert_eq!(scene.hit_test(Point { x: 65, y: 5 }), None);
    }

    #[test]
    fn failed_commit_changes_nothing() {
        let mut scene = Scene::new();
        let node = scene
            .create(WINDOWS, None, Rect::new(0, 0, 10, 10))
            .unwrap();
        let stale = NodeId {
            slot: 99,
            generation: 1,
        };
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .set_geometry(node, Rect::new(30, 40, 50, 60))
            .set_visible(stale, true);

        assert_eq!(scene.commit(transaction), Err(SceneError::StaleNode(stale)));
        assert_eq!(scene.node(node).unwrap().geometry, Rect::new(0, 0, 10, 10));
    }

    #[test]
    fn endpoint_cannot_mutate_another_personality() {
        let mut scene = Scene::new();
        let node = scene
            .create(WINDOWS, None, Rect::new(0, 0, 10, 10))
            .unwrap();
        let mut transaction = Transaction::new(OS2);
        transaction.set_visible(node, true);
        assert_eq!(scene.commit(transaction), Err(SceneError::NotOwner(node)));
    }

    #[test]
    fn stale_handle_does_not_alias_reused_slot() {
        let mut scene = Scene::new();
        let old = scene.create(WINDOWS, None, Rect::default()).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.destroy(old);
        scene.commit(transaction).unwrap();

        let new = scene.create(WINDOWS, None, Rect::default()).unwrap();
        assert_ne!(old, new);
        assert!(scene.node(old).is_none());
        assert!(scene.node(new).is_some());
    }

    #[test]
    fn cycles_are_rejected_atomically() {
        let mut scene = Scene::new();
        let parent = scene.create(WINDOWS, None, Rect::default()).unwrap();
        let child = scene
            .create(WINDOWS, Some(parent), Rect::default())
            .unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.reparent(parent, Some(child));
        assert_eq!(scene.commit(transaction), Err(SceneError::Cycle));
        assert_eq!(scene.node(parent).unwrap().parent, None);
    }

    #[test]
    fn destroying_a_parent_retires_the_subtree() {
        let mut scene = Scene::new();
        let parent = scene.create(WINDOWS, None, Rect::default()).unwrap();
        let child = scene
            .create(WINDOWS, Some(parent), Rect::default())
            .unwrap();
        show(&mut scene, WINDOWS, parent);
        let mut transaction = Transaction::new(WINDOWS);
        transaction.destroy(parent);
        scene.commit(transaction).unwrap();
        assert!(scene.node(parent).is_none());
        assert!(scene.node(child).is_none());
    }

    #[test]
    fn exiting_endpoint_removes_its_windows_and_allows_slot_reuse() {
        let mut manager = WindowManager::new(Presentation::Desktop);
        let old = manager.desktop.ensure_window_node(
            WINDOWS, PresentationKey(1), Rect::new(0, 0, 40, 30),
        ).unwrap();
        let child = manager.desktop.scene.create(
            WINDOWS, Some(old), Rect::new(1, 1, 10, 10),
        ).unwrap();
        let survivor = manager.desktop.ensure_window_node(
            OS2, PresentationKey(1), Rect::new(0, 0, 40, 30),
        ).unwrap();
        let surface = manager.desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.attach(old, Some(surface)).set_visible(old, true);
        manager.desktop.commit(transaction).unwrap();
        let mut transaction = Transaction::new(OS2);
        transaction.set_visible(survivor, true);
        manager.desktop.commit(transaction).unwrap();
        manager.focus(WindowManager::primary_window(WINDOWS));
        manager.enter_fullscreen(WindowManager::primary_window(WINDOWS));

        manager.remove_endpoint(WINDOWS);

        assert!(manager.desktop.node_state(old).is_none());
        assert!(manager.desktop.node_state(child).is_none());
        assert!(manager.desktop.node_state(survivor).is_some());
        assert!(manager.desktop.surface_id(WINDOWS, SurfaceKey(1)).is_none());
        assert_eq!(manager.desktop.focused(), None);
        assert_eq!(manager.focused(), None);
        assert_eq!(manager.mode(WindowManager::primary_window(WINDOWS)), WindowMode::Windowed);
        let replacement = manager.desktop.ensure_window_node(
            WINDOWS, PresentationKey(1), Rect::new(0, 0, 40, 30),
        ).unwrap();
        assert_ne!(old, replacement);
        assert_eq!(manager.desktop.geometry(replacement), Some(Rect::new(20, 16, 40, 30)));
        assert_ne!(surface, manager.desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap());
    }

    #[test]
    fn compositor_honors_stacking_and_converts_formats() {
        let mut scene = Scene::new();
        let back = scene.create(WINDOWS, None, Rect::new(0, 0, 2, 1)).unwrap();
        let front = scene.create(WINDOWS, None, Rect::new(1, 0, 1, 1)).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .attach(back, Some(SurfaceId(10)))
            .set_visible(back, true)
            .attach(front, Some(SurfaceId(11)))
            .set_visible(front, true);
        scene.commit(transaction).unwrap();

        let red = vga::PixelFormat::NATIVE.encode(0x00ff_0000).to_le_bytes();
        let blue = vga::PixelFormat::NATIVE.encode(0x0000_00ff).to_le_bytes();
        let sources = [
            Content {
                id: SurfaceId(10),
                buffer: PixelBuffer::new(1, 1, 4, vga::PixelFormat::NATIVE, &red).unwrap(),
            },
            Content {
                id: SurfaceId(11),
                buffer: PixelBuffer::new(1, 1, 4, vga::PixelFormat::NATIVE, &blue).unwrap(),
            },
        ];
        let mut output = vec![];
        scene
            .compose(&sources, 2, 1, vga::PixelFormat::RGB565, &mut output)
            .unwrap();

        assert_eq!(output, [
            vga::PixelFormat::RGB565.encode(0x00ff_0000),
            vga::PixelFormat::RGB565.encode(0x0000_00ff),
        ].iter().flat_map(|p| (*p as u16).to_le_bytes()).collect::<Vec<_>>());
    }

    #[test]
    fn compositor_copies_display_encoded_packed_surface() {
        let mut scene = Scene::new();
        let node = scene.create(WINDOWS, None, Rect::new(0, 0, 2, 1)).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.attach(node, Some(SurfaceId(12))).set_visible(node, true);
        scene.commit(transaction).unwrap();
        let packed = [0x34, 0x12, 0xcd, 0xab];
        let contents = [Content {
            id: SurfaceId(12),
            buffer: PixelBuffer::new(
                2, 1, 4, vga::PixelFormat::RGB565, &packed,
            ).unwrap(),
        }];
        let mut output = vec![];
        scene.compose(&contents, 2, 1, vga::PixelFormat::RGB565, &mut output).unwrap();
        assert_eq!(output, packed);
    }

    #[test]
    fn packed_target_blending_preserves_neighbour_pixels() {
        for format in [vga::PixelFormat::RGB332, vga::PixelFormat::RGB555,
            vga::PixelFormat::RGB565, vga::PixelFormat::RGB888, vga::PixelFormat::NATIVE]
        {
            let step = usize::from(format.bytes_per_pixel);
            let red = format.encode(0xFF0000).to_le_bytes();
            let blue = format.encode(0x0000FF).to_le_bytes();
            let source = PixelBuffer::new(1, 1, step, format, &red[..step]).unwrap();
            let mut output = vec![0xEE; 3 * step];
            output[step..2 * step].copy_from_slice(&blue[..step]);
            let mut target = Target { local: false, width: 3, height: 1, format, pixels: &mut output };
            blit_scaled(source, Rect::new(1, 0, 1, 1), Rect::new(0, 0, 3, 1), 128, &mut target);
            assert_eq!(&output[step..2 * step], &format.encode(0x80007F).to_le_bytes()[..step]);
            assert!(output[..step].iter().chain(output[2 * step..].iter()).all(|&b| b == 0xEE));
        }
    }

    #[test]
    fn same_format_blits_preserve_encoded_bits_with_clipping_and_scaling() {
        for format in [vga::PixelFormat::RGB332, vga::PixelFormat::RGB555, vga::PixelFormat::RGB565,
            vga::PixelFormat::RGB888, vga::PixelFormat::NATIVE]
        {
            let words = [0x0001, 0x1234, 0x5a73, 0x0062, 0x3210, 0x7abc];
            let step = usize::from(format.bytes_per_pixel);
            let stride = 3 * step + 5;
            let mut packed = vec![0xee; stride * 2];
            for (i, pixel) in words.iter().copied().enumerate() {
                let start = (i / 3) * stride + (i % 3) * step;
                packed[start..start + step].copy_from_slice(&u32::to_le_bytes(pixel)[..step]);
            }
            let dense: Vec<u8> = words.iter()
                .flat_map(|p| p.to_le_bytes().into_iter().take(step)).collect();
            for source in [
                PixelBuffer::new(3, 2, 3 * step, format, &dense).unwrap(),
                PixelBuffer::new(3, 2, stride, format, &packed).unwrap(),
            ] {
                for destination in [Rect::new(1, 1, 3, 2), Rect::new(-1, -1, 3, 2),
                    Rect::new(4, 3, 3, 2), Rect::new(-1, 0, 7, 5), Rect::new(1, 1, 2, 1),
                    Rect::new(-4, -3, 3, 2)]
                {
                    for clip in [Rect::new(0, 0, 5, 4), Rect::new(2, 1, 2, 2),
                        Rect::new(-2, -2, 3, 3), Rect::new(8, 8, 1, 1), Rect::new(-10, -10, 20, 20)]
                    {
                        let mut pixels = vec![0xee; 20 * step];
                        let mut expected = pixels.clone();
                        for y in 0..4 {
                            for x in 0..5 {
                                let point = Point { x, y };
                                if destination.contains(point) && clip.contains(point) {
                                    let sx = ((x - destination.x) as usize * 3) / destination.width as usize;
                                    let sy = ((y - destination.y) as usize * 2) / destination.height as usize;
                                    let at = (y as usize * 5 + x as usize) * step;
                                    expected[at..at + step].copy_from_slice(&words[sy * 3 + sx].to_le_bytes()[..step]);
                                }
                            }
                        }
                        let mut target = Target { local: false, width: 5, height: 4, format, pixels: &mut pixels };
                        blit_scaled(source, destination, clip, 255, &mut target);
                        assert_eq!(pixels, expected, "format={format:?} destination={destination:?} clip={clip:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn compositor_scales_content_and_applies_ancestor_clip() {
        let mut scene = Scene::new();
        let parent = scene.create(WINDOWS, None, Rect::new(0, 0, 4, 1)).unwrap();
        let child = scene
            .create(WINDOWS, Some(parent), Rect::new(0, 0, 4, 1))
            .unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .set_visible(parent, true)
            .set_clip(parent, Some(Rect::new(0, 0, 3, 1)))
            .attach(child, Some(SurfaceId(20)))
            .set_visible(child, true);
        scene.commit(transaction).unwrap();

        let pixels = [0x00ff_0000u32.to_le_bytes(), 0x0000_ff00u32.to_le_bytes()].concat();
        let source = [Content {
            id: SurfaceId(20),
            buffer: PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &pixels).unwrap(),
        }];
        let mut output = vec![];
        scene
            .compose(&source, 4, 1, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        assert_eq!(native_pixels(&output), vec![0x00ff_0000, 0x00ff_0000, 0x0000_ff00, 0]);
    }

    #[test]
    fn pixel_buffer_rejects_incomplete_storage() {
        assert_eq!(
            PixelBuffer::new(2, 2, 8, vga::PixelFormat::NATIVE, &[0; 15]).unwrap_err(),
            BufferError::TooShort
        );
    }

    #[test]
    fn focused_endpoint_rises_to_top_of_retained_stack() {
        let mut desktop = Desktop::new();
        let key = PresentationKey(1);
        let windows = desktop
            .ensure_node(WINDOWS, key, Rect::new(0, 0, 1, 1))
            .unwrap();
        let os2 = desktop
            .ensure_node(OS2, key, Rect::new(0, 0, 1, 1))
            .unwrap();
        assert_ne!(windows, os2);
        let windows_surface = desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap();
        let os2_surface = desktop.ensure_surface(OS2, SurfaceKey(1)).unwrap();

        let mut windows_tx = Transaction::new(WINDOWS);
        windows_tx
            .attach(windows, Some(windows_surface))
            .set_visible(windows, true);
        desktop.commit(windows_tx).unwrap();
        let mut os2_tx = Transaction::new(OS2);
        os2_tx
            .attach(os2, Some(os2_surface))
            .set_visible(os2, true);
        desktop.commit(os2_tx).unwrap();

        let red = 0x00ff_0000u32.to_le_bytes();
        let blue = 0x0000_00ffu32.to_le_bytes();
        let contents = [
            Content { id: windows_surface, buffer: PixelBuffer::new(
                1, 1, 4, vga::PixelFormat::NATIVE, &red,
            ).unwrap() },
            Content { id: os2_surface, buffer: PixelBuffer::new(
                1, 1, 4, vga::PixelFormat::NATIVE, &blue,
            ).unwrap() },
        ];
        let mut output = vec![];

        desktop
            .compose_surfaces(&contents, 1, 1, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        assert_eq!(native_pixels(&output), vec![0x0000_00ff]);
        assert_eq!(desktop.hit_test(Point::default()).unwrap().endpoint, OS2);

        assert!(desktop.focus(WINDOWS));
        desktop
            .compose_surfaces(&contents, 1, 1, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        assert_eq!(native_pixels(&output), vec![0x00ff_0000]);
        assert_eq!(desktop.focused(), Some(WINDOWS));
        assert_eq!(desktop.hit_test(Point::default()).unwrap().endpoint, WINDOWS);

        assert!(desktop.focus(OS2));
        desktop
            .compose_surfaces(&contents, 1, 1, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        assert_eq!(native_pixels(&output), vec![0x0000_00ff]);
        assert_eq!(desktop.focused(), Some(OS2));
        assert_eq!(desktop.hit_test(Point::default()).unwrap().endpoint, OS2);

        assert_eq!(
            desktop
                .ensure_node(WINDOWS, key, Rect::new(99, 99, 9, 9))
                .unwrap(),
            windows
        );
    }

    #[test]
    fn task_switcher_raises_preview_without_changing_live_focus() {
        let active_window = WindowManager::primary_window(WINDOWS);
        let mut manager = WindowManager::new(Presentation::Desktop);
        let active = manager.desktop.ensure_node(
            WINDOWS, PresentationKey(1), Rect::new(0, 0, 640, 480),
        ).unwrap();
        let preview = manager.desktop.ensure_node(
            OS2, PresentationKey(1), Rect::new(0, 0, 900, 600),
        ).unwrap();
        let active_surface = manager.desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap();
        let preview_surface = manager.desktop.ensure_surface(OS2, SurfaceKey(1)).unwrap();
        let mut active_tx = Transaction::new(WINDOWS);
        active_tx.attach(active, Some(active_surface)).set_visible(active, true);
        manager.desktop.commit(active_tx).unwrap();
        let mut preview_tx = Transaction::new(OS2);
        preview_tx.attach(preview, Some(preview_surface)).set_visible(preview, true);
        manager.desktop.commit(preview_tx).unwrap();
        manager.focus(active_window);

        manager.sync_task_switcher_preview(WINDOWS, Some(OS2), 900, 600);

        assert_eq!(manager.desktop.focused(), Some(WINDOWS));
        assert_eq!(manager.desktop.bindings.len(), 2, "preview must not duplicate a surface");
        assert_eq!(manager.desktop.scene.node(active).unwrap().geometry,
            Rect::new(0, 0, 640, 480), "switcher layout must not mutate retained geometry");
        assert_eq!(manager.switcher_target, Some(Rect::new(619, 385, 266, 200)));
        assert_eq!(manager.desktop.scene.roots.last(), Some(&active),
            "browsing must not mutate the retained stack");
        let red = 0x00ff_0000u32.to_le_bytes();
        let blue = 0x0000_00ffu32.to_le_bytes();
        let frame = manager.compose_processes(
            |endpoint, _| {
                let pixels = if endpoint == WINDOWS { &red } else { &blue };
                PixelBuffer::new(1, 1, 4, vga::PixelFormat::NATIVE, pixels).ok()
            },
            900,
            600,
            vga::PixelFormat::NATIVE,
        ).unwrap();
        let pixel = |x: usize, y: usize| {
            let at = (y * 900 + x) * 4;
            u32::from_le_bytes(frame.pixels[at..at + 4].try_into().unwrap())
        };
        assert_eq!(pixel(40, 30), 0x0000_00ff, "highlighted still is above the stack");
        assert_eq!(pixel(700, 500), 0x00ff_0000,
            "active task remains visible over a fullscreen preview");
        assert_eq!(pixel(550, 300), 0x0000_00ff,
            "active retained geometry is not also composed");
        let stable_revision = manager.desktop.revision;
        manager.sync_task_switcher_preview(WINDOWS, Some(OS2), 900, 600);
        assert_eq!(manager.desktop.revision, stable_revision,
            "stable preview must wait for the producer instead of repainting per timer tick");

        // A live producer may republish a different native resolution. The
        // compositor reflows its destination without writing it back.
        let mut publish = Transaction::new(WINDOWS);
        publish.set_geometry(active, Rect::new(0, 0, 320, 200));
        manager.desktop.commit(publish).unwrap();
        manager.sync_task_switcher_preview(WINDOWS, Some(OS2), 900, 600);
        assert_eq!(manager.desktop.scene.node(active).unwrap().geometry,
            Rect::new(0, 0, 320, 200));
        assert_eq!(manager.switcher_target, Some(Rect::new(585, 398, 300, 187)));

        manager.sync_task_switcher_preview(WINDOWS, None, 900, 600);
        assert_eq!(manager.desktop.scene.node(active).unwrap().geometry,
            Rect::new(0, 0, 320, 200));
        assert_eq!(manager.switcher_target, None);
        assert_eq!(manager.desktop.focused(), Some(WINDOWS));
    }

    #[test]
    fn surface_identity_is_independent_of_process_owned_buffer_size() {
        let mut desktop = Desktop::new();
        let surface = desktop.ensure_surface(WINDOWS, SurfaceKey(7)).unwrap();
        assert_eq!(
            desktop.ensure_surface(WINDOWS, SurfaceKey(7)).unwrap(),
            surface
        );
        let node = desktop
            .ensure_node(WINDOWS, PresentationKey(7), Rect::new(0, 0, 2, 1))
            .unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction
            .attach(node, Some(surface))
            .set_visible(node, true);
        desktop.commit(transaction).unwrap();
        desktop.focus(WINDOWS);

        let pixels = [0x0000_00ffu32.to_le_bytes(), 0x0000_ff00u32.to_le_bytes()].concat();
        let contents = [Content { id: surface, buffer: PixelBuffer::new(
            2, 1, 8, vga::PixelFormat::NATIVE, &pixels,
        ).unwrap() }];

        let mut output = vec![];
        desktop
            .compose_surfaces(&contents, 2, 1, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        assert_eq!(native_pixels(&output), vec![0x0000_00ff, 0x0000_ff00]);
    }

    #[test]
    fn surface_damage_is_separate_from_scene_damage() {
        let mut manager = WindowManager::new(Presentation::Desktop);
        let surface = manager.desktop.ensure_surface(WINDOWS, SurfaceKey(9)).unwrap();
        let node = manager.desktop.ensure_node(
            WINDOWS, PresentationKey(9), Rect::new(1, 0, 2, 1),
        ).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.attach(node, Some(surface)).set_visible(node, true);
        manager.desktop.commit(transaction).unwrap();
        let mut pixels = [0x00ff_0000u32.to_le_bytes(), 0x0000_ff00u32.to_le_bytes()].concat();

        {
            let frame = manager.compose_processes(
                |_, _| PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &pixels).ok(),
                4, 1, vga::PixelFormat::NATIVE,
            ).unwrap();
            assert_eq!(frame.damage, vec![Rect::new(0, 0, 4, 1)]);
        }
        {
            let frame = manager.compose_processes(
                |_, _| PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &pixels).ok(),
                4, 1, vga::PixelFormat::NATIVE,
            ).unwrap();
            assert!(frame.damage.is_empty());
        }

        pixels[..4].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
        manager.desktop.damage_surface(WINDOWS, SurfaceKey(9));
        let frame = manager.compose_processes(
            |_, _| PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &pixels).ok(),
            4, 1, vga::PixelFormat::NATIVE,
        ).unwrap();
        assert_eq!(frame.damage, vec![Rect::new(1, 0, 2, 1)]);
        assert_eq!(native_pixels(frame.pixels)[1], 0x0000_00ff);
    }

    #[test]
    fn windowed_stack_has_offset_and_focus_frame() {
        let mut manager = WindowManager::new(Presentation::Desktop);
        let first = manager.desktop.ensure_window_node(
            WINDOWS, PresentationKey(1), Rect::new(0, 0, 40, 30),
        ).unwrap();
        let surface = manager.desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.attach(first, Some(surface)).set_visible(first, true);
        manager.desktop.commit(transaction).unwrap();
        let second = manager.desktop.ensure_window_node(
            OS2, PresentationKey(1), Rect::new(0, 0, 40, 30),
        ).unwrap();
        assert_eq!(manager.desktop.geometry(second), Some(Rect::new(20, 16, 40, 30)));
        manager.focus(WindowManager::primary_window(WINDOWS));
        let red = 0x00ff_0000u32.to_le_bytes();
        let frame = manager.compose_processes(
            |_, _| PixelBuffer::new(1, 1, 4, vga::PixelFormat::NATIVE, &red).ok(),
            64, 48, vga::PixelFormat::NATIVE,
        ).unwrap();
        let pixel = |x: usize, y: usize| {
            let at = (y * 64 + x) * 4;
            u32::from_le_bytes(frame.pixels[at..at + 4].try_into().unwrap())
        };
        assert_eq!(pixel(1, 1), 0x57b9f4);
        assert_eq!(pixel(10, 10), 0x00ff_0000);
    }

    #[test]
    fn returning_from_fullscreen_redraws_the_entire_desktop() {
        let window = WindowManager::primary_window(WINDOWS);
        let mut manager = WindowManager::new(Presentation::Desktop);
        let node = manager.desktop.ensure_node(
            WINDOWS, PresentationKey(1), Rect::new(0, 0, 2, 1),
        ).unwrap();
        let surface = manager.desktop.ensure_surface(WINDOWS, SurfaceKey(1)).unwrap();
        let mut transaction = Transaction::new(WINDOWS);
        transaction.attach(node, Some(surface)).set_visible(node, true);
        manager.desktop.commit(transaction).unwrap();
        let blue = 0x0000_00ffu32.to_le_bytes();
        let compose = |manager: &mut WindowManager| manager.compose_processes(
            |_, _| PixelBuffer::new(1, 1, 4, vga::PixelFormat::NATIVE, &blue).ok(),
            4, 2, vga::PixelFormat::NATIVE,
        ).unwrap().damage;
        assert_eq!(compose(&mut manager), vec![Rect::new(0, 0, 4, 2)]);
        assert!(compose(&mut manager).is_empty());
        manager.enter_fullscreen(window);
        manager.release_output_buffers();
        assert_eq!(manager.composed.capacity(), 0);
        assert_eq!(manager.osd_pixels.capacity(), 0);
        assert_eq!(manager.desktop.geometry(node), Some(Rect::new(0, 0, 2, 1)));
        manager.enter_windowed(window);
        assert_eq!(compose(&mut manager), vec![Rect::new(0, 0, 4, 2)]);
    }

    #[test]
    fn selecting_a_window_restores_its_remembered_presentation() {
        let windows = WindowManager::primary_window(WINDOWS);
        let os2 = WindowManager::primary_window(OS2);
        let mut manager = WindowManager::new(Presentation::Fullscreen(windows));

        assert_eq!(manager.presentation(), Presentation::Fullscreen(windows));
        assert!(!manager.uses_desktop());
        assert!(manager.select_window(os2));
        assert_eq!(manager.presentation(), Presentation::Desktop);
        assert_eq!(manager.focused(), Some(os2));
        assert_eq!(manager.desktop().focused(), Some(OS2));

        manager.select_window(windows);
        assert_eq!(manager.presentation(), Presentation::Fullscreen(windows));
        manager.enter_windowed(windows);
        manager.select_window(os2);
        manager.select_window(windows);
        assert_eq!(manager.presentation(), Presentation::Desktop);
    }

    #[test]
    fn retained_composition_draws_pointer() {
        let mut desktop = Desktop::new();
        desktop.set_pointer(Point { x: 1, y: 1 });
        let mut output = vec![];
        desktop
            .compose_surfaces(&[], 16, 20, vga::PixelFormat::NATIVE, &mut output)
            .unwrap();
        let pixel = |x: usize, y: usize| {
            let at = (y * 16 + x) * 4;
            u32::from_le_bytes(output[at..at + 4].try_into().unwrap())
        };
        assert_eq!(pixel(1, 1), 0x0000_0000);
        assert_eq!(pixel(2, 5), 0x00ff_ffff);
    }

    #[test]
    fn resident_scene_owns_background_and_uses_current_decoded_vga() {
        let mut manager = WindowManager::new(Presentation::Desktop);
        for (endpoint, key, x) in [(WINDOWS, SurfaceKey(2), 0), (OS2, SurfaceKey(1), 2)] {
            let surface = manager.desktop.ensure_surface(endpoint, key).unwrap();
            let node = manager.desktop.ensure_node(endpoint, PresentationKey(1), Rect::new(x, 0, 2, 1)).unwrap();
            let mut tx = Transaction::new(endpoint);
            tx.attach(node, Some(surface)).set_visible(node, true);
            manager.desktop.commit(tx).unwrap();
        }
        let mut live = [0x00ff0000u32.to_le_bytes(); 2].concat();
        let mut retained = [0x000000ffu32.to_le_bytes(); 2].concat();
        let resolve = |owner, _| PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE,
            if owner == WINDOWS { &live } else { &retained }).ok();
        let expected = manager.compose_processes(resolve, 4, 1, vga::PixelFormat::NATIVE).unwrap().pixels.to_vec();
        let mut resident = None;
        manager.publish_processes(&mut resident, |owner, _| PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE,
            if owner == WINDOWS { &live } else { &retained }).ok(), Some(WINDOWS), vga::PixelFormat::NATIVE);
        manager.publish_processes(&mut resident, |_, _| panic!("unchanged producers must not be sampled"),
            Some(WINDOWS), vga::PixelFormat::NATIVE);
        let mut snapshot = resident.unwrap();
        retained.fill(0);
        let mut output = vec![0; 16];
        snapshot.render(PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &live).ok(),
            4, 1, vga::PixelFormat::NATIVE, &mut output);
        assert_eq!(output, expected);
        live.copy_from_slice(&[0x0000ff00u32.to_le_bytes(); 2].concat());
        snapshot.render(PixelBuffer::new(2, 1, 8, vga::PixelFormat::NATIVE, &live).ok(),
            4, 1, vga::PixelFormat::NATIVE, &mut output);
        assert_eq!(&output[..8], &live);
        assert_eq!(&output[8..], &expected[8..]);
    }

    #[test]
    fn fullscreen_is_presentation_not_window_identity() {
        let window = WindowManager::primary_window(WINDOWS);
        let mut manager = WindowManager::new(Presentation::Desktop);
        manager.enter_fullscreen(window);

        assert_eq!(manager.presentation(), Presentation::Fullscreen(window));
        assert_eq!(manager.focused(), Some(window));
        assert_eq!(WindowManager::window_endpoint(window), WINDOWS);
    }

    #[test]
    fn presentation_toggle_is_retained_per_window() {
        let windows = WindowManager::primary_window(WINDOWS);
        let os2 = WindowManager::primary_window(OS2);
        let mut manager = WindowManager::new(Presentation::Desktop);

        assert_eq!(manager.toggle_presentation(windows), WindowMode::Fullscreen);
        manager.select_window(os2);
        assert_eq!(manager.presentation(), Presentation::Desktop);
        manager.select_window(windows);
        assert_eq!(manager.presentation(), Presentation::Fullscreen(windows));
    }
}


/// Persistent renderer state. Scene transactions and producer publications
/// update it; rendering never asks the producer to rebuild a frame.
/// OSD pixels are painted here from an owned list of text/rectangle commands.
pub(crate) struct ResidentScene {
    revision: u64,
    scene: Scene,
    sources: Vec<SnapshotSource>,
    live: Option<SurfaceId>,
    switcher: Option<SwitcherComposition>,
    focused: Option<EndpointId>,
    pointer: Option<Point>,
}
struct SnapshotSource {
    id: SurfaceId, width: usize, height: usize, stride: usize,
    format: vga::PixelFormat, pixels: Vec<u8>,
    paint: Option<crate::kernel::osd::PaintList>,
}
impl SnapshotSource {
    fn new(id: SurfaceId, source: PixelBuffer<'_>) -> Self {
        Self { id, width: source.width, height: source.height, stride: source.stride,
            format: source.format, pixels: source.pixels.to_vec(), paint: None }
    }
    fn buffer(&self) -> PixelBuffer<'_> {
        PixelBuffer { width: self.width, height: self.height, stride: self.stride,
            format: self.format, pixels: &self.pixels }
    }
}
impl WindowManager {
    pub(crate) fn publish_processes<'a>(
        &mut self, resident: &mut Option<ResidentScene>,
        resolve: impl Fn(EndpointId, SurfaceKey) -> Option<PixelBuffer<'a>>,
        live_owner: Option<EndpointId>, format: vga::PixelFormat,
    ) {
        let desktop = &mut self.desktop;
        let scene = resident.get_or_insert_with(|| ResidentScene {
            revision: desktop.revision.wrapping_sub(1), scene: Scene::default(), sources: Vec::new(),
            live: None, switcher: None, focused: None, pointer: None,
        });
        if scene.revision != desktop.revision {
            scene.scene.clone_from(&desktop.scene);
            scene.revision = desktop.revision;
        }
        let live = desktop.surfaces.iter().find(|s|
            Some(s.owner) == live_owner && s.key == SurfaceKey(2)).map(|s| s.id);
        scene.sources.retain(|s| Some(s.id) != live && desktop.surfaces.iter().any(|d| d.id == s.id));
        for surface in &desktop.surfaces {
            if Some(surface.id) == live { continue; }
            let index = scene.sources.iter().position(|s| s.id == surface.id);
            // A surface publication transfers the producer's latest contents.
            // Unchanged retained surfaces already belong to the renderer.
            if !surface.dirty && index.is_some() { continue; }
            if surface.owner == EndpointId(u32::MAX) && surface.key == SurfaceKey(u64::MAX) {
                if !crate::kernel::osd::is_open() { continue; }
                let Some(rect) = self.osd_rect else { continue; };
                let Some(paint) = self.osd_paint.take() else { continue; };
                let index = index.unwrap_or_else(|| {
                    scene.sources.push(SnapshotSource { id: surface.id, width: 0, height: 0,
                        stride: 0, format, pixels: Vec::new(), paint: None });
                    scene.sources.len() - 1
                });
                let source = &mut scene.sources[index];
                source.width = rect.width as usize;
                source.height = rect.height as usize;
                source.stride = source.width * usize::from(format.bytes_per_pixel);
                source.format = format;
                source.pixels.resize(source.stride * source.height, 0);
                source.paint = Some(paint);
            } else if let Some(buffer) = resolve(surface.owner, surface.key) {
                if let Some(index) = index {
                    let source = &mut scene.sources[index];
                    source.width = buffer.width; source.height = buffer.height;
                    source.stride = buffer.stride; source.format = buffer.format;
                    source.pixels.resize(buffer.pixels.len(), 0);
                    source.pixels.copy_from_slice(buffer.pixels);
                } else {
                    scene.sources.push(SnapshotSource::new(surface.id, buffer));
                }
            }
        }
        scene.live = live;
        scene.switcher = match (self.switcher_active, self.switcher_highlighted,
            self.switcher_node, self.switcher_target) {
            (Some(active), Some(highlighted), Some(node), Some(target)) =>
                Some(SwitcherComposition { active, highlighted, node, target }),
            _ => None,
        };
        scene.focused = desktop.focused();
        scene.pointer = desktop.pointer;
        desktop.finish_damage();
    }
}

impl ResidentScene {
    pub(crate) fn render(&mut self, live: Option<PixelBuffer<'_>>, width: usize, height: usize,
        format: vga::PixelFormat, output: &mut Vec<u8>) {
        for source in &mut self.sources {
            if let Some(paint) = &source.paint {
                paint.render(&mut source.pixels, source.width, source.height, source.format);
            }
        }
        let resolve = |id| {
            if self.live == Some(id) { live }
            else { self.sources.iter().find(|s| s.id == id).map(SnapshotSource::buffer) }
        };
        let damage = [Rect::new(0, 0, width as u32, height as u32)];
        self.scene.compose_switcher_regions_with(&resolve, width, height, format, output,
            SwitcherRegions { local: true, layout: self.switcher, damage: &damage, focused: self.focused })
            .expect("resident composition dimensions");
        if let Some(point) = self.pointer { draw_pointer(output, width, height, format, point); }
    }
}
