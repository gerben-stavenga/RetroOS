//! Ring-3 DOS audio subsystem backed by the kernel's generic `SYS_PCM` stream
//! over `IPC_VA`.
//!
//! Starts with PC Speaker (`sound::speaker::Speaker`) and provides the Ring-3
//! 44.1 kHz stereo 16-bit PCM mixer into which ISA DMA, GUS, Sound Blaster,
//! and MPU-401 are migrated.

use core::cell::UnsafeCell;

use dos_abi::SYS_PCM;
use crate::os_syscall5;

const SAMPLE_RATE: u32 = 44_100;
const CHANNELS: u32 = 2;
const BITS: u32 = 16;
const BYTES_PER_FRAME: usize = 4; // stereo i16
/// Max frames per `IPC_VA` write (4096 / 4 = 1024 frames = ~23 ms).
const MAX_CHUNK_FRAMES: usize = arch_abi::PAGE_SIZE / BYTES_PER_FRAME;
/// Cap how much audio we render in a single tick (~50 ms).
const MAX_TICK_FRAMES: usize = 2048;

struct AudioState {
    pcm_handle: u32,
    last_ns: u64,
    frac_ns: u64,
    spk_enabled: bool,
    spk: sound::speaker::Speaker,
}

struct AudioCell(UnsafeCell<AudioState>);
unsafe impl Sync for AudioCell {}

static AUDIO: AudioCell = AudioCell(UnsafeCell::new(AudioState {
    pcm_handle: 0,
    last_ns: 0,
    frac_ns: 0,
    spk_enabled: false,
    spk: sound::speaker::Speaker::new(),
}));

#[inline]
fn state_mut() -> &'static mut AudioState {
    unsafe { &mut *AUDIO.0.get() }
}

impl AudioState {
    fn ensure_stream(&mut self) -> Option<u32> {
        if self.pcm_handle != 0 {
            return Some(self.pcm_handle);
        }
        let rc = os_syscall5(SYS_PCM, 0, SAMPLE_RATE, CHANNELS, BITS, 0);
        if rc > 0 {
            self.pcm_handle = rc as u32;
            Some(self.pcm_handle)
        } else {
            None
        }
    }

    fn is_active(&self) -> bool {
        self.spk_enabled
    }

    fn pump(&mut self, now_ns: u64) {
        if self.last_ns == 0 {
            self.last_ns = now_ns;
            return;
        }
        let elapsed = now_ns.saturating_sub(self.last_ns);
        self.last_ns = now_ns;
        if !self.is_active() {
            self.frac_ns = 0;
            return;
        }
        let total_num = elapsed.saturating_mul(u64::from(SAMPLE_RATE)) + self.frac_ns;
        let frames = (total_num / 1_000_000_000) as usize;
        self.frac_ns = total_num % 1_000_000_000;
        let mut remaining = frames.min(MAX_TICK_FRAMES);
        if remaining == 0 {
            return;
        }
        let Some(handle) = self.ensure_stream() else {
            return;
        };
        let mut mix = [(0i32, 0i32); MAX_CHUNK_FRAMES];
        let ipc = arch_abi::landing::IPC_VA as usize as *mut u8;
        let gain = 1_454i32;
        while remaining > 0 {
            let n = remaining.min(MAX_CHUNK_FRAMES);
            for slot in &mut mix[..n] {
                *slot = (0, 0);
            }
            self.spk.mix_into(SAMPLE_RATE, (gain, gain), &mut mix[..n]);
            unsafe {
                for (i, &(l, r)) in mix[..n].iter().enumerate() {
                    let li = l.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                    let ri = r.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
                    let off = i * 4;
                    core::ptr::copy_nonoverlapping(li.to_le_bytes().as_ptr(), ipc.add(off), 2);
                    core::ptr::copy_nonoverlapping(ri.to_le_bytes().as_ptr(), ipc.add(off + 2), 2);
                }
            }
            let bytes = (n * BYTES_PER_FRAME) as u32;
            let _ = os_syscall5(SYS_PCM, 1, handle, bytes, 0, 0);
            remaining -= n;
        }
    }
}

pub(crate) fn set_speaker_divisor(divisor: u16, now_ns: u64) {
    let st = state_mut();
    st.pump(now_ns);
    st.spk.set_divisor(divisor);
}

pub(crate) fn set_speaker_port61(val: u8, now_ns: u64) {
    let st = state_mut();
    st.pump(now_ns);
    st.spk_enabled = (val & 3) == 3;
    st.spk.set_port61(val);
}

pub(crate) fn tick(now_ns: u64) {
    state_mut().pump(now_ns);
}
