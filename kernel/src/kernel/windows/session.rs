//! Boot-session shared storage. Guest views do not own these physical pages.
#![forbid(unsafe_code)]
use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use crate::kernel::platform::SharedPages;

// Wine 11's session header contains 32744 user entries of 32 bytes each.
// The session exists for the lifetime of the kernel, including when no app has a view.
const SIZE: u32 = 1024 * 1024;
const SLOT_SIZE: usize = 8192;
// Wine caches mapped blocks with block.offset < object.offset. Its server
// puts allocation metadata before each published record. Reserve a prefix too,
// so no record starts on a 64 KiB mapping boundary or straddles its block.
const PREFIX: usize = 16;
const PAYLOAD_SIZE: usize = SLOT_SIZE - PREFIX - 16;
struct Arena {
    header: Option<SharedPages>,
    chunks: Vec<SharedPages>,
    next: u64,
    free: Vec<u64>,
    users: Vec<(u16, bool)>,
}
static BACKING: spin::Mutex<Arena> = spin::Mutex::new(Arena {
    header: None,
    chunks: Vec::new(),
    next: SIZE as u64,
    free: Vec::new(),
    users: Vec::new(),
});

fn write_u64_words(words: &[AtomicU32], word_off: usize, val: u64) {
    words[word_off].store(val as u32, Ordering::Relaxed);
    words[word_off + 1].store((val >> 32) as u32, Ordering::Relaxed);
}

pub(super) fn allocate_object(id: u64) -> u64 {
    let mut arena = BACKING.lock();
    let offset = if let Some(o) = arena.free.pop() {
        o
    } else {
        let o = arena.next + PREFIX as u64;
        arena.next += SLOT_SIZE as u64;
        o
    };
    let index = (offset - SIZE as u64) as usize / 65536;
    while arena.chunks.len() <= index {
        arena.chunks.push(SharedPages::allocate(16));
    }
    let byte_off = offset as usize % 65536;
    let word_off = byte_off / 4;
    let words = arena.chunks[index].words();
    // Preserve the seqlock generation across reuse so cached locators notice it.
    let version = begin_write(words, word_off);
    for w in &words[word_off + 2..word_off + (SLOT_SIZE - PREFIX) / 4] {
        w.store(0, Ordering::Relaxed);
    }
    write_u64_words(words, word_off + 2, id);
    end_write(words, word_off, version);
    offset
}
pub(super) fn release_object(offset: u64) {
    let mut arena = BACKING.lock();
    let index = (offset - SIZE as u64) as usize / 65536;
    let word_off = (offset as usize % 65536) / 4;
    let words = arena.chunks[index].words();
    let version = begin_write(words, word_off);
    write_u64_words(words, word_off + 2, 0);
    end_write(words, word_off, version);
    arena.free.push(offset);
}
#[derive(Default)]
pub(super) struct State {
    handles: Vec<bool>,
    views: Vec<u32>,
}

pub(super) fn call<A: crate::Core>(
    machine: &mut A,
    state: &mut WindowsState,
    args: [u32; 6],
) -> u32 {
    let [op, handle, offset, size, flags, _] = args;
    if op == 0 {
        let slot = state
            .session
            .handles
            .iter()
            .position(|h| !*h)
            .unwrap_or(state.session.handles.len());
        if slot == state.session.handles.len() {
            state.session.handles.push(true);
        } else {
            state.session.handles[slot] = true;
        }
        ipc_write_u32(crate::kernel::memory::ipc(machine), 0, 0x73000000 | (slot as u32 * 4));
        return 0;
    }
    if op == 3 {
        let Some(i) = state.session.views.iter().position(|&base| base == handle) else {
            return 0xc0000019;
        };
        memory::call(machine, state, Api::MemoryRelease, handle, 0, 1);
        state.session.views.swap_remove(i);
        return 0;
    }
    let Some(slot) = handle
        .checked_sub(0x73000000)
        .filter(|h| h % 4 == 0)
        .map(|h| h as usize / 4)
        .filter(|&i| state.session.handles.get(i) == Some(&true))
    else {
        return 0xc0000008;
    };
    if op == 2 {
        state.session.handles[slot] = false;
        return 0;
    }
    if op != 1 || offset & 65535 != 0 || flags != 2 {
        return 0xc000000d;
    }
    let mut backing = BACKING.lock();
    let (pages, src_page, available) = if offset < SIZE {
        let hdr = backing
            .header
            .get_or_insert_with(|| SharedPages::allocate(SIZE as usize / 4096));
        (hdr.clone(), offset as usize / 4096, SIZE - offset)
    } else {
        let Some(chunk) = backing.chunks.get((offset - SIZE) as usize / 65536) else {
            return 0xc000001f;
        };
        (chunk.clone(), 0, 65536)
    };
    let length = if size == 0 {
        available
    } else {
        let Some(n) = size
            .checked_add(4095)
            .map(|n| n & !4095)
            .filter(|&n| n <= available)
        else {
            return 0xc000001f;
        };
        n
    };
    let requested = ipc_read_u32(crate::kernel::memory::ipc(machine), 0);
    let base = memory::call(machine, state, Api::MemoryReserve, requested, length, 0);
    if base == 0 {
        return 0xc0000018;
    }
    // The boot session owns the allocation permanently. Read-only guest aliases
    // are removed with the view/address space; they never free the allocation.
    pages.map_slice(machine, src_page, base as usize / 4096, length as usize / 4096);
    crate::kernel::memory::protect(machine, base as usize / 4096, length as usize / 4096, false, false);
    memory::adopt_shared(state, base, 0);
    state.session.views.push(base);
    let ipc = crate::kernel::memory::ipc(machine);
    ipc_write_u32(ipc, 0, base);
    ipc_write_u32(ipc, 4, length);
    0
}

/// Update a live shared record while advancing the generation observed by Wine.
pub(super) fn write_object(offset: u64, data: &[u8]) {
    write_object_part(offset, 0, data);
}
pub(super) fn write_object_part(offset: u64, start: usize, data: &[u8]) {
    assert!(start <= PAYLOAD_SIZE && data.len() <= PAYLOAD_SIZE - start);
    let arena = BACKING.lock();
    let chunk = &arena.chunks[(offset - SIZE as u64) as usize / 65536];
    let byte_off = offset as usize % 65536;
    let word_off = byte_off / 4;
    let words = chunk.words();
    let version = begin_write(words, word_off);
    chunk.copy_to(byte_off + 16 + start, data);
    end_write(words, word_off, version);
}

// Writers hold BACKING. Publish an odd low word before changing either the
// payload or the high word, then release the final even low word. This keeps
// Wine's 64-bit seqlock layout without requiring AtomicU64 on the i686 kernel.
fn begin_write(words: &[AtomicU32], word_off: usize) -> u32 {
    words[word_off].fetch_add(1, Ordering::AcqRel)
}
fn end_write(words: &[AtomicU32], word_off: usize, previous: u32) {
    if previous == u32::MAX - 1 {
        let high = words[word_off + 1].load(Ordering::Relaxed);
        words[word_off + 1].store(high.wrapping_add(1), Ordering::Relaxed);
    }
    words[word_off].store(previous.wrapping_add(2), Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_sequence_carries_into_high_word_before_even_publication() {
        let words = [AtomicU32::new(u32::MAX - 1), AtomicU32::new(0)];
        let version = begin_write(&words, 0);
        assert_eq!(words[0].load(Ordering::Relaxed), u32::MAX);
        assert_eq!(words[1].load(Ordering::Relaxed), 0);
        end_write(&words, 0, version);
        assert_eq!(words[0].load(Ordering::Relaxed), 0);
        assert_eq!(words[1].load(Ordering::Relaxed), 1);
    }
}

// USER handles refer to session slots, independently of process object handles.
// Publish uniq last, and invalidate it before reusing any locator fields.
pub(super) fn allocate_user(
    id: u64,
    offset: u64,
    kind: u16,
    owner: [u32; 2],
) -> Option<u32> {
    let mut arena = BACKING.lock();
    let i = arena
        .users
        .iter()
        .position(|u| !u.1)
        .unwrap_or(arena.users.len());
    if i >= 32744 {
        return None;
    }
    if i == arena.users.len() {
        arena.users.push((0, false));
    }
    let generation = match arena.users[i].0.wrapping_add(1) {
        0 | 0xffff => 1,
        n => n,
    };
    arena.users[i] = (generation, true);
    let hdr = arena
        .header
        .get_or_insert_with(|| SharedPages::allocate(SIZE as usize / 4096));
    let words = hdr.words();
    let base = i * 8;
    write_u64_words(words, base, offset);
    words[base + 2].store(owner[0], Ordering::Relaxed);
    words[base + 3].store(owner[1], Ordering::Relaxed);
    write_u64_words(words, base + 4, id);
    words[base + 6].store(
        u32::from(kind) | ((generation as u32) << 16),
        Ordering::Release,
    );
    Some((0x20 + (i as u32 * 2)) | ((generation as u32) << 16))
}
pub(super) fn release_user(handle: u32) {
    let mut arena = BACKING.lock();
    let i = ((handle & 0xffff) - 0x20) as usize / 2;
    assert_eq!(arena.users[i], ((handle >> 16) as u16, true));
    let hdr = arena.header.as_ref().expect("session header allocated");
    hdr.words()[i * 8 + 6].store(0, Ordering::Release);
    arena.users[i].1 = false;
}
