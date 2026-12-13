//! Pixel transport only: Wine owns drawing and window policy; RetroOS owns
//! snapshots consumed by its compositor. Guest pointers never escape this call.
use super::*;

pub(super) fn call<A: crate::Core>(machine: &mut A, state: &mut WindowsState, args: [u32; 3]) -> u32 {
    let [op, _, _] = args;
    if op == 0 {
        let ipc = crate::kernel::memory::ipc(machine);
        for (i, n) in [screen_size().0 as u32, screen_size().1 as u32, 32].into_iter().enumerate() {
            ipc_write_u32(ipc, i * 4, n);
        }
        return 0;
    }
    if op == 4 {
        let ipc = crate::kernel::memory::ipc(machine);
        let hwnd = ipc_read_u32(ipc, 0);
        let y_start = ipc_read_u32(ipc, 4) as usize;
        let x_start = ipc_read_u32(ipc, 8) as usize;
        let row_width = ipc_read_u32(ipc, 12) as usize;
        let row_count = ipc_read_u32(ipc, 16) as usize;
        let Some(w) = state.windows.iter_mut().find(|w| w.hwnd == hwnd) else {
            return 0xc0010578;
        };
        let width = w.width as usize;
        let height = w.height as usize;
        let Some(total_bytes) = row_width.checked_mul(row_count).and_then(|n| n.checked_mul(4)) else {
            return 0xc000000d;
        };
        if x_start + row_width > width || y_start + row_count > height || total_bytes > 3584 {
            return 0xc000000d;
        }
        for r in 0..row_count {
            let y = y_start + r;
            let dst_start = (y * width + x_start) * 4;
            let dst_end = dst_start + row_width * 4;
            let src_start = 64 + r * row_width * 4;
            let src_end = src_start + row_width * 4;
            w.pixels[dst_start..dst_end].copy_from_slice(&ipc[src_start..src_end]);
            for pixel in w.pixels[dst_start..dst_end].chunks_exact_mut(4) {
                pixel.swap(0, 2);
                pixel[3] = 255;
            }
        }
        return 0;
    }
    if op == 5 {
        state.dirty = true;
        user_objects::order_surfaces(state, state.tid);
        return 0;
    }
    if !(1..=3).contains(&op) { return 0xc000000d; }
    let p: [u32; 13] = {
        let ipc = crate::kernel::memory::ipc(machine);
        core::array::from_fn(|i| ipc_read_u32(ipc, i * 4))
    };
    let tid = state.tid;
    let Some((hwnd, _, pid)) = user_objects::window_owner(state, tid, p[0]) else {
        return 0xc0010578;
    };
    if pid != state.pid { return 0xc0000022; }
    let mut p = p;
    p[0] = hwnd;
    if op == 1 {
        let (width, height) = (p[3] as usize, p[4] as usize);
        let stride = if p[12] == 0 { width } else { p[12] as usize };
        if stride < width || stride > 4096 || width == 0 || height == 0 || width > 4096 || height > 4096
            || p[5].checked_add((stride * height * 4) as u32).is_none()
            || p[6] > p[8] || p[7] > p[9] || p[8] as usize > width || p[9] as usize > height {
            return 0xc000000d;
        }
        let i = if let Some(i) = state.windows.iter().position(|w| w.hwnd == hwnd) { i } else {
            state.windows.push(Window { hwnd, parent: 0, x: 0, y: 0, width: 0, height: 0, visible: false, pixels: Vec::new() });
            state.windows.len() - 1
        };
        let w = &mut state.windows[i];
        let resized = w.width != p[3] || w.height != p[4];
        w.width = p[3]; w.height = p[4]; w.x = p[1] as i32; w.y = p[2] as i32; w.visible = p[10] != 0;
        w.pixels.resize(width * height * 4, 0);
        let [left, top, right, bottom] = if resized { [0, 0, p[3], p[4]] } else { [p[6], p[7], p[8], p[9]] };
        let ipc = crate::kernel::memory::ipc(machine);
        for (idx, val) in [hwnd, left, top, right, bottom].into_iter().enumerate() {
            ipc_write_u32(ipc, idx * 4, val);
        }
        return 0;
    }
    let status = transport(state, op, p, |_, _| {});
    if status == 0 { user_objects::order_surfaces(state, tid); }
    status
}

fn transport(state: &mut WindowsState, op: u32, p: [u32; 13], mut copy: impl FnMut(usize, &mut [u8])) -> u32 {
    let hwnd = p[0];
    let index = state.windows.iter().position(|w| w.hwnd == hwnd);
    if op == 2 {
        if let Some(i) = index { state.windows.remove(i); state.dirty = true; }
        return 0;
    }
    if op == 3 {
        if let Some(i) = index {
            let w = &mut state.windows[i];
            w.x = p[1] as i32; w.y = p[2] as i32; w.visible = p[10] != 0;
            // Z-order comes from the window server, including NOZORDER and
            // positioning before a surface has received its first pixels.
            state.dirty = true;
        }
        return 0;
    }
    let (width, height) = (p[3] as usize, p[4] as usize);
    let stride = if p[12] == 0 { width } else { p[12] as usize };
    if stride < width || stride > 4096 || width == 0 || height == 0 || width > 4096 || height > 4096
        || p[5].checked_add((stride * height * 4) as u32).is_none()
        || p[6] > p[8] || p[7] > p[9] || p[8] as usize > width || p[9] as usize > height {
        return 0xc000000d;
    }
    let i = if let Some(i) = index { i } else {
        state.windows.push(Window { hwnd, parent: 0, x: 0, y: 0, width: 0, height: 0, visible: false, pixels: Vec::new() });
        state.windows.len() - 1
    };
    let w = &mut state.windows[i];
    let resized = w.width != p[3] || w.height != p[4];
    w.width = p[3]; w.height = p[4]; w.x = p[1] as i32; w.y = p[2] as i32; w.visible = p[10] != 0;
    w.pixels.resize(width * height * 4, 0);
    // A newly allocated snapshot needs all pixels, even if Wine's damage is small.
    let [left, top, right, bottom] = if resized { [0, 0, width, height] }
        else { [p[6] as usize, p[7] as usize, p[8] as usize, p[9] as usize] };
    for y in top..bottom {
        let start = (y * width + left) * 4;
        let end = (y * width + right) * 4;
        copy(p[5] as usize + (y * stride + left) * 4, &mut w.pixels[start..end]);
        // Wine's top-down BI_RGB is BGRX; existing Windows surfaces use RGBX.
        for pixel in w.pixels[start..end].chunks_exact_mut(4) { pixel.swap(0, 2); pixel[3] = 255; }
    }
    state.dirty = true;
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn geometry_publication_does_not_raise_a_background_window() {
        let mut state = WindowsState::new();
        for hwnd in [7, 8] {
            let p = [hwnd, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0];
            assert_eq!(transport(&mut state, 1, p, |_, pixels| pixels.fill(0)), 0);
        }
        // A background window can move/repaint after its owned popup appears.
        // Surface transport must not independently make it the front window.
        let p = [7, 10, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0];
        assert_eq!(transport(&mut state, 3, p, |_, _| unreachable!()), 0);
        assert_eq!(state.windows.iter().map(|w| w.hwnd).collect::<Vec<_>>(), [7, 8]);
        assert_eq!((state.windows[0].x, state.windows[0].y), (10, 20));
    }
    #[test]
    fn padded_surface_rows_are_not_presented() {
        let mut state = WindowsState::new();
        let p = [7, 0, 0, 1, 2, 0, 0, 0, 1, 2, 1, 0, 2];
        let source = [3, 2, 1, 0, 99, 99, 99, 0, 6, 5, 4, 0, 99, 99, 99, 0];
        assert_eq!(transport(&mut state, 1, p, |a, b| b.copy_from_slice(&source[a..a+b.len()])), 0);
        assert_eq!(state.windows[0].pixels, [1, 2, 3, 255, 4, 5, 6, 255]);
        assert_eq!((state.windows[0].width, state.windows[0].height), (1, 2));
    }
    #[test]
    fn snapshots_damage_resize_and_lifecycle() {
        let mut state = WindowsState::new();
        let mut p = [7, 10, 20, 2, 1, 0, 1, 0, 2, 1, 1, 0, 0];
        let source = [3, 2, 1, 0, 6, 5, 4, 0];
        assert_eq!(transport(&mut state, 1, p, |a, b| b.copy_from_slice(&source[a..a+b.len()])), 0);
        assert_eq!(state.windows[0].pixels, [1, 2, 3, 255, 4, 5, 6, 255]);
        assert_eq!((state.windows[0].x, state.windows[0].y), (10, 20));
        let source = [30, 20, 10, 0, 60, 50, 40, 0];
        assert_eq!(transport(&mut state, 1, p, |a, b| b.copy_from_slice(&source[a..a+b.len()])), 0);
        assert_eq!(state.windows[0].pixels, [1, 2, 3, 255, 40, 50, 60, 255]);
        p[3] = 1; p[6] = 0; p[8] = 1;
        assert_eq!(transport(&mut state, 1, p, |a, b| b.copy_from_slice(&source[a..a+b.len()])), 0);
        assert_eq!(state.windows[0].pixels, [10, 20, 30, 255]);
        p[1] = 42; p[10] = 0;
        assert_eq!(transport(&mut state, 3, p, |_, _| panic!("position must not read pixels")), 0);
        assert_eq!(state.windows[0].x, 42);
        assert!(!state.windows[0].visible);
        p[8] = 2;
        assert_eq!(transport(&mut state, 1, p, |_, _| panic!("invalid damage must not read pixels")), 0xc000000d);
        assert_eq!(transport(&mut state, 2, p, |_, _| panic!("destroy must not read pixels")), 0);
        assert!(state.windows.is_empty());
    }
}
