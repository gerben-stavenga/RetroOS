//! Buffered PCM sources, mixed by the existing audio service on its owning core.
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use crate::kernel::media::Shared;
use crate::kernel::memory::{self, SharedPages};

const CAPACITY: usize = 32768;
const RING_DATA_WORD_OFF: usize = dos_abi::PCM_RING_DATA_OFF / 4;
const RING_FRAMES: usize = dos_abi::PCM_RING_FRAMES as usize;
const RING_MASK: usize = RING_FRAMES - 1;
const INVALID: u32 = 0xc000000d;

enum Backing {
    Queue(VecDeque<(i16, i16)>),
    Ring { pages: SharedPages, user_va: u32 },
}

struct Stream {
    backing: Backing,
    rate: u32,
    channels: u32,
    bits: u32,
    phase: u64,
    consumed: u64,
    last_frame: u64,
    output_rate: u32,
    paused: bool,
    volume: u32,
}
static STREAMS: Shared<Vec<Arc<Shared<Stream>>>> = Shared::new(Vec::new());
#[derive(Default)]
pub(crate) struct Handles(Vec<Option<Arc<Shared<Stream>>>>);
impl Handles {
    pub(crate) fn clear(&mut self) {
        let mut streams = STREAMS.lock();
        streams.retain(|s| !self.0.iter().flatten().any(|owner| Arc::ptr_eq(s, owner)));
        self.0.clear();
    }

    /// Duplicate every open shared-ring pipe into `child_space`: each ring
    /// gets its own fresh `SharedPages` mapped at the same `user_va` and its
    /// own independent `Stream` endpoint in `STREAMS`.
    pub(crate) fn fork_into<A: crate::Core>(
        &self,
        machine: &mut A,
        child_space: &mut A::AddressSpace,
    ) -> Self {
        let mut specs: Vec<(usize, u32, u32, bool, u32)> = Vec::new();
        for (idx, slot) in self.0.iter().enumerate() {
            let Some(owner) = slot else { continue };
            let st = owner.lock();
            if let Backing::Ring { user_va, .. } = st.backing {
                specs.push((idx, st.rate, user_va, st.paused, st.volume));
            }
        }
        if specs.is_empty() {
            return Self::default();
        }
        let mut child = Self(alloc::vec![None; self.0.len()]);
        let parent_space = machine.activate(core::mem::take(child_space));
        for (idx, rate, user_va, paused, volume) in specs {
            let pages = SharedPages::allocate(dos_abi::PCM_RING_PAGES);
            let words = pages.words();
            words[0].store(0, Ordering::Relaxed);
            words[1].store(0, Ordering::Relaxed);
            words[2].store(dos_abi::PCM_RING_FRAMES, Ordering::Relaxed);
            words[3].store(rate, Ordering::Relaxed);
            pages.map(machine, (user_va as usize) >> 12, dos_abi::PCM_RING_PAGES, true);
            let stream = Arc::new(Shared::new(Stream {
                backing: Backing::Ring { pages, user_va },
                rate,
                channels: 2,
                bits: 16,
                phase: 0,
                consumed: 0,
                last_frame: 0,
                output_rate: rate,
                paused,
                volume,
            }));
            STREAMS.lock().push(stream.clone());
            child.0[idx] = Some(stream);
        }
        *child_space = machine.activate(parent_space);
        memory::ensure_ipc(machine);
        child
    }

    /// Negotiate a zero-copy shared SPSC stereo-i16 PCM ring mapped at `user_va`.
    pub(crate) fn open_ring<A: crate::Core>(
        &mut self,
        machine: &mut A,
        rate: u32,
        user_va: u32,
    ) -> Option<u32> {
        if !(4000..=192000).contains(&rate) || user_va == 0 || (user_va & 0xFFF) != 0 {
            return None;
        }
        let vpage = (user_va as usize) >> 12;
        if !memory::user_pages(vpage, dos_abi::PCM_RING_PAGES) {
            return None;
        }
        if self.0.iter().flatten().count() >= 16 {
            return None;
        }
        let pages = SharedPages::allocate(dos_abi::PCM_RING_PAGES);
        let words = pages.words();
        words[0].store(0, Ordering::Relaxed);
        words[1].store(0, Ordering::Relaxed);
        words[2].store(dos_abi::PCM_RING_FRAMES, Ordering::Relaxed);
        words[3].store(rate, Ordering::Relaxed);
        pages.map(machine, vpage, dos_abi::PCM_RING_PAGES, true);
        let stream = Arc::new(Shared::new(Stream {
            backing: Backing::Ring { pages, user_va },
            rate,
            channels: 2,
            bits: 16,
            phase: 0,
            consumed: 0,
            last_frame: 0,
            output_rate: rate,
            paused: false,
            volume: u32::MAX,
        }));
        STREAMS.lock().push(stream.clone());
        let i = self.0.iter().position(Option::is_none).unwrap_or(self.0.len());
        if i == self.0.len() { self.0.push(None); }
        self.0[i] = Some(stream);
        Some(i as u32 + 1)
    }

    pub(crate) fn close_ring<A: crate::Core>(&mut self, machine: &mut A, handle: u32) -> bool {
        let Some(idx) = handle.checked_sub(1).map(|i| i as usize) else { return false; };
        let Some(owner) = self.0.get_mut(idx).and_then(|slot| slot.take()) else { return false; };
        if let Backing::Ring { user_va, .. } = owner.lock().backing
            && let Ok(start) = arch_abi::UserPage::new(u64::from(user_va))
        {
            let _ = memory::unmap(machine, start, dos_abi::PCM_RING_PAGES);
        }
        STREAMS.lock().retain(|s| !Arc::ptr_eq(s, &owner));
        true
    }
}
impl Drop for Handles { fn drop(&mut self) { self.clear(); } }
impl Stream {
    fn played(&self, frontier: u64) -> u64 {
        let ahead = self.last_frame.saturating_sub(frontier);
        self.consumed.saturating_sub(ahead * u64::from(self.rate) / u64::from(self.output_rate.max(1)))
    }
    fn has_data(&self) -> bool {
        match &self.backing {
            Backing::Queue(q) => !q.is_empty(),
            Backing::Ring { pages, .. } => {
                let words = pages.words();
                words[0].load(Ordering::Acquire) != words[1].load(Ordering::Relaxed)
            }
        }
    }
    fn mix(&mut self, frames: &mut [(i32,i32)], rate: u32, base: u64) {
        if self.paused { return; }
        self.output_rate = rate;
        let step = (u64::from(self.rate) << 32) / u64::from(rate.max(1));
        match &mut self.backing {
            Backing::Queue(q) => {
                for (i, frame) in frames.iter_mut().enumerate() {
                    let Some(&(l,r)) = q.front() else { self.phase = 0; break; };
                    frame.0 += i32::from(l) * (self.volume & 65535) as i32 / 65535;
                    frame.1 += i32::from(r) * (self.volume >> 16) as i32 / 65535;
                    self.phase += step;
                    let count = (self.phase >> 32) as usize;
                    self.phase &= 0xffff_ffff;
                    let count = count.min(q.len());
                    q.drain(..count);
                    self.consumed += count as u64;
                    self.last_frame = base + i as u64 + 1;
                }
            }
            Backing::Ring { pages, .. } => {
                let words = pages.words();
                let w = words[0].load(Ordering::Acquire);
                let mut r = words[1].load(Ordering::Relaxed);
                let mut avail = (w.wrapping_sub(r) as usize).min(RING_FRAMES);
                if avail == 0 {
                    self.phase = 0;
                    return;
                }
                let start_r = r;
                for (i, frame) in frames.iter_mut().enumerate() {
                    if avail == 0 {
                        self.phase = 0;
                        break;
                    }
                    let packed = words[RING_DATA_WORD_OFF + ((r as usize) & RING_MASK)]
                        .load(Ordering::Relaxed);
                    let l = (packed & 0xFFFF) as u16 as i16;
                    let r_s = (packed >> 16) as u16 as i16;
                    frame.0 += i32::from(l) * (self.volume & 65535) as i32 / 65535;
                    frame.1 += i32::from(r_s) * (self.volume >> 16) as i32 / 65535;
                    self.phase += step;
                    let count = ((self.phase >> 32) as usize).min(avail);
                    self.phase &= 0xffff_ffff;
                    r = r.wrapping_add(count as u32);
                    avail -= count;
                    self.consumed += count as u64;
                    self.last_frame = base + i as u64 + 1;
                }
                if r != start_r {
                    words[1].store(r, Ordering::Release);
                }
            }
        }
    }
}
pub(super) fn mix(frames: &mut [(i32,i32)], rate: u32, base: u64) {
    // Registration/removal happens on the kernel core, never on the media core.
    // Holding the registry keeps every allocation alive until mixing finishes.
    let Some(streams) = STREAMS.try_lock() else { return; };
    for stream in streams.iter() {
        if let Some(mut stream) = stream.try_lock() { stream.mix(frames,rate,base); }
    }
}
pub(crate) fn call<A: crate::Core>(machine: &mut A, handles: &mut Handles, args: [u32;6]) -> u32 {
    let [op,handle,data,size,_,out] = args;
    if op == 0 {
        if data == 0 || out == 0 { return INVALID; }
        let rate = machine.read::<u32>(data as u64);
        let channels = machine.read::<u32>((data as usize+4) as u64);
        let bits = machine.read::<u32>((data as usize+8) as u64);
        if !(4000..=192000).contains(&rate) || !matches!(channels,1|2) || !matches!(bits,8|16) { return INVALID; }
        if handles.0.iter().flatten().count() >= 16 { return 0xc000009a; }
        let stream = Arc::new(Shared::new(Stream { backing:Backing::Queue(VecDeque::with_capacity(CAPACITY)),rate,channels,bits,
            phase:0,consumed:0,last_frame:0,output_rate:rate,paused:false,volume:u32::MAX }));
        STREAMS.lock().push(stream.clone());
        let i = handles.0.iter().position(Option::is_none).unwrap_or(handles.0.len());
        if i == handles.0.len() { handles.0.push(None); }
        handles.0[i] = Some(stream);
        machine.write::<u32>(out as u64,i as u32+1);
        return 0;
    }
    if op == 6 && handle == 0 {
        for owner in handles.0.iter().flatten() { owner.lock().volume = data; }
        return 0;
    }
    let Some(i) = handle.checked_sub(1).map(|i|i as usize) else { return 0xc0000008; };
    let Some(Some(owner)) = handles.0.get(i) else { return 0xc0000008; };
    if op == 5 {
        STREAMS.lock().retain(|s| !Arc::ptr_eq(s, owner));
        handles.0[i] = None;
        return 0;
    }
    let mut stream = owner.lock();
    match op {
        1 => {
            if out == 0 || data == 0 && size != 0 { return INVALID; }
            let stride = stream.channels * stream.bits / 8;
            if size % stride != 0 { return INVALID; }
            let bits = stream.bits;
            let channels = stream.channels;
            let Backing::Queue(ref mut q) = stream.backing else { return INVALID; };
            let count = (size/stride).min((CAPACITY-q.len()) as u32);
            for n in 0..count {
                let address = data as usize+(n*stride) as usize;
                let sample = |address| if bits == 8 {
                    (i16::from(machine.read::<u8>(address))-128)*256
                } else { machine.read::<i16>(address) };
                let l = sample(address as u64);
                let r = if channels == 1 {l} else {sample((address+(bits/8) as usize) as u64)};
                q.push_back((l,r));
            }
            machine.write::<u32>(out as u64,count*stride);
        },
        2 => {
            if out == 0 { return INVALID; }
            let bytes = stream.played(super::played_frames()) * u64::from(stream.channels*stream.bits/8);
            machine.write::<u64>(out as u64,bytes);
        },
        3 => {
            if let Backing::Queue(ref mut q) = stream.backing { q.clear(); }
            stream.phase=0;stream.consumed=0;stream.last_frame=0;
        },
        4 => stream.paused = data != 0,
        6 => stream.volume = data,
        _ => return INVALID,
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_waits_for_play_cursor_and_pause_retains_samples() {
        let mut s = Stream {backing: Backing::Queue([(100,-100);100].into_iter().collect()),rate:1000,channels:2,bits:16,
            phase:0,consumed:0,last_frame:0,output_rate:1000,paused:true,volume:u32::MAX};
        s.mix(&mut [(0,0);10],1000,0);
        assert!(s.has_data());
        s.paused=false;
        let mut frames=[(0,0);100];s.mix(&mut frames,1000,200);
        assert_eq!(frames,[(100,-100);100]);
        assert_eq!(s.played(200),0);
        assert_eq!(s.played(250),50);
        assert_eq!(s.played(300),100);
        assert_eq!(s.played(400),100);
    }
    #[test]
    fn resampling_consumes_source_frames_at_the_source_rate() {
        let mut s = Stream {backing: Backing::Queue([(100,100);100].into_iter().collect()),rate:1000,channels:1,bits:8,
            phase:0,consumed:0,last_frame:0,output_rate:2000,paused:false,volume:u32::MAX};
        s.mix(&mut [(0,0);100],2000,0);
        assert_eq!(s.consumed,50);
        assert_eq!(s.played(50),25);
    }
}

pub(super) fn needs_clock() -> bool {
    STREAMS.try_lock().is_none_or(|streams| streams.iter().any(|stream|
        stream.try_lock().is_none_or(|stream| !stream.paused && stream.has_data())))
}
