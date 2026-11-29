//! The real VGA card: saving its live state and putting it back.
//!
//! A machine has one VGA, and more than one thing wants the screen — a DOS
//! program, a Linux program, the kernel console. Whoever is not holding the
//! card keeps its screen as a *model* (`LegacyVgaState`, a passive register file
//! and four plane images that belongs to the machine model, not here), and the
//! two functions below are the only code that moves state between that model
//! and the silicon. `save` reads the card into a model; `restore` programs a
//! model into the card.
//!
//! This is a driver, not personality code: `platform` calls it on a display
//! handover and `linux` calls it when a graphical thread suspends, exactly as
//! DOS does. It lived inside `dos/machine/vga.rs` for a long time, which had
//! a Linux thread reaching through the DOS personality to touch the CRTC.
//!
//! What is NOT here: mode classification, the planar write logic, rendering,
//! and the emulated port model. Those are the machine's model of a VGA and
//! run with no card present at all.

use vga::{AcState, LegacyVgaState};

/// QEMU's VGA backend does not reconstruct chain-4/odd-even aperture contents
/// reliably from flat plane transfers. Keep its extra CPU-aperture capture and
/// replay behind one switch so conforming-hardware behavior is easy to test.
const QEMU_COMPAT: bool = true;

/// The real card's Attribute-Controller flip-flop and latched index.
///
/// The flip-flop phase is not port-readable, so it must be tracked. The
/// latched address (including PAS) is readable only on some VGA-compatible
/// hardware. Because both belong to the *card*, the tracker is global rather
/// than per-thread (a thread's own AC state lives in its `LegacyVgaState`).
/// The guest's own 0x3C0 writes reach it through [`track_ac_write`] when the
/// port is passed through to a native card.
static mut AC: AcState = AcState::new();

/// Note a guest write to 0x3C0 that went through to the real card, keeping
/// the tracker in step with the flip-flop it cannot read back.
pub fn track_ac_write(val: u8) {
    unsafe {
        if !AC.pending_data {
            // Index write — latch the full byte, PAS bit included.
            AC.index = val;
        }
        AC.pending_data = !AC.pending_data;
    }
}

/// Note the flip-flop reset that reading 0x3DA performs on the real card.
pub fn track_ac_reset() {
    unsafe { AC.pending_data = false; }
}

/// Destructively read one AC register. The caller brackets this with a
/// firmware checkpoint restore, so resetting the flip-flop here does not
/// become process-visible.
pub fn read_ac_register(index: u8) -> u8 {
    use crate::kernel::portio::{inb, outb};
    let _ = inb(0x3DA);
    outb(0x3C0, index & 0x1F);
    inb(0x3C1)
}

/// Spill generic VGA's four inaccessible data latches through write mode 1.
/// The caller first restores a VBE 4F04 checkpoint containing the original
/// latches, and restores it again after this destructive probe.
pub fn write_latches_and_readback(state: &mut LegacyVgaState) {
    use crate::kernel::portio::outb;

    const SCRATCH: usize = 0xFFFF;
    // Preserve the latch contents while selecting a flat A0000 view. VGA
    // register writes do not reload the latches; only the memory read below
    // does, after write mode 1 has already copied them to all four planes.
    outb(0x3C4, 2); outb(0x3C5, 0x0F);
    outb(0x3C4, 4); outb(0x3C5, 0x06);
    outb(0x3CE, 5); outb(0x3CF, 0x01);
    outb(0x3CE, 6); outb(0x3CF, 0x05);
    let p = (crate::LOW_MEM_BASE + 0xA0000 + SCRATCH) as *mut u8;
    unsafe { core::ptr::write_volatile(p, 0); }
    for plane in 0..4u8 {
        outb(0x3CE, 4); outb(0x3CF, plane);
        state.latches.set(plane as usize, unsafe { core::ptr::read_volatile(p) });
    }
    state.latches_valid.set(1);
}

fn flip_flop_probe(plane_enable_before: u8) -> u8 {
    const PLANE_ENABLE_DATA: u8 = 0x02;
    const WRITABLE_MASK: u8 = 0x0F;

    let old = plane_enable_before & WRITABLE_MASK;
    let mut probe = old ^ 1;
    if probe == PLANE_ENABLE_DATA {
        probe = old ^ 2;
    }
    probe
}

/// Recover the AC index/data flip-flop phase after a VBE 4F04 checkpoint has
/// restored it. Register 12h is used instead of the program's selected
/// register: its low four Color Plane Enable bits are defined and writable on
/// every VGA. Two writes make the result depend on the original phase.
pub fn correct_flip_flop_phase(state: &mut LegacyVgaState, plane_enable_before: u8) {
    use crate::kernel::portio::{inb, outb};

    const PLANE_ENABLE: u8 = 0x12;
    // In data phase, the first write touches register 12h only if it was
    // already selected, producing low bits 2. Pick a probe distinct from both
    // possible data-phase results: the original value and 2.
    let probe = flip_flop_probe(plane_enable_before);

    // Original index phase: select 12h, then write `probe` to it.
    // Original data phase: write 12h to the old selection, then select
    // `probe` as the next index.
    outb(0x3C0, PLANE_ENABLE);
    outb(0x3C0, probe);

    let _ = inb(0x3DA);
    outb(0x3C0, PLANE_ENABLE);
    let observed = inb(0x3C1) & 0x0F;
    state.ac_pending_data.set(u8::from(observed != probe));
}

#[cfg(test)]
mod tests {
    use super::flip_flop_probe;

    #[test]
    fn phase_probe_differs_from_both_data_phase_results() {
        for old in 0..=0x0F {
            let probe = flip_flop_probe(old);
            assert_ne!(probe, old);
            assert_ne!(probe, 0x02);
        }
    }
}

/// Synchronize the software tracker after the BIOS has restored the exact AC
/// index and phase discovered by [`correct_flip_flop_phase`].
pub fn checkpoint_restored(state: &LegacyVgaState) {
    unsafe {
        AC = AcState {
            index: state.ac_index.get(),
            pending_data: state.ac_pending_data.get() != 0,
        };
    }
}

/// Read only the register subset that determines the current VGA mode. Index
/// latches are restored, no sequencer reset is asserted, and VRAM/DAC/AC are
/// untouched, so COMMAND.COM can decide whether a mode-3 BIOS call is needed
/// without disturbing a child's implicit text-screen return value.
pub fn read_mode_regs() -> vga::Regs {
    use crate::kernel::portio::{inb, outb};
    let seq_index = inb(0x3C4);
    let gc_index = inb(0x3CE);
    let misc = inb(0x3CC);
    let crtc_port = if misc & 1 != 0 { 0x3D4 } else { 0x3B4 };
    let crtc_index = inb(crtc_port);
    let mut seq = [0u8; 5];
    let mut gc = [0u8; 9];
    let mut crtc = [0u8; 25];
    for i in 0..5u8 {
        outb(0x3C4, i);
        seq[i as usize] = inb(0x3C5);
    }
    for i in 0..9u8 {
        outb(0x3CE, i);
        gc[i as usize] = inb(0x3CF);
    }
    for i in 0..25u8 {
        outb(crtc_port, i);
        crtc[i as usize] = inb(crtc_port + 1);
    }
    outb(0x3C4, seq_index);
    outb(0x3CE, gc_index);
    outb(crtc_port, crtc_index);
    vga::Regs { crtc, seq, gc, misc }
}

pub fn is_standard_text_mode(_cap: &crate::kernel::platform::VgaCap) -> bool {
    vga::is_standard_text(&read_mode_regs())
}

/// Read the live card's whole register file, DAC and plane memory into
/// `state`. Called when a thread stops owning the physical display and its
/// screen must survive as a model (`NativeVga -> EmulatedVga`). When
/// `cirrus_readback` is set, capture CR24/CR22 hidden state before the first
/// 3DA reset or VGA memory read can destroy it.
pub fn save(
    cap: &crate::kernel::platform::VgaCap,
    state: &mut LegacyVgaState,
    cirrus_readback: bool,
) {
    use crate::kernel::portio::{inb, outb};
    if state.planes.is_empty() {
        state.planes = alloc::vec![0u8; 4 * 65536];
    }
    state.latches_valid.set(0);
    // Reading the AC address register does not disturb its flip-flop. Defer
    // the first 3DA read until all Cirrus hidden state has been captured.
    let plat = crate::kernel::platform::get();
    let index = inb(0x3C0); // address-register readback (incl. PAS)
    state.ac_index.set(index);
    state.ac_pas_valid = plat.host != crate::kernel::platform::Host::Qemu;

    // Capture index registers BEFORE the save loops overwrite them.
    state.seq_index.set(inb(0x3C4));
    state.crtc_index.set(inb(0x3D4));
    state.gc_index.set(inb(0x3CE));

    // Save all registers
    state.misc_output.set(inb(0x3CC));
    state.feature_ctl.set(inb(0x3CA));
    for i in 0..5u8 { outb(0x3C4, i); state.seq.set(i as usize, inb(0x3C5)); }
    for i in 0..25u8 { outb(0x3D4, i); state.crtc.set(i as usize, inb(0x3D5)); }
    for i in 0..9u8 { outb(0x3CE, i); state.gc.set(i as usize, inb(0x3CF)); }

    // Cirrus makes the otherwise-hidden state readable. The regular CRTC/GC
    // indices and GC4 value are already in `state`, so this participates in
    // the surrounding save transaction instead of maintaining a nested set
    // of temporary index saves. The index registers themselves are restored
    // once at the end of `save`.
    if cirrus_readback {
        outb(0x3D4, 0x24);
        state.ac_pending_data.set(u8::from(inb(0x3D5) & 0x80 != 0));
        outb(0x3CE, 4);
        for plane in 0..4u8 {
            outb(0x3CF, plane);
            outb(0x3D4, 0x22);
            state.latches.set(plane as usize, inb(0x3D5));
        }
        // Only the QEMU compatibility aperture reads below need the original
        // read-map selection before the flat plane walk takes control.
        if QEMU_COMPAT {
            outb(0x3CF, state.gc.get(4));
        }
        state.latches_valid.set(1);
    } else {
        // Provisional only; the checkpoint oracle corrects it after this save.
        state.ac_pending_data.set(0);
    }

    save_dac(cap, state);

    // Attribute Controller — must reset flipflop EACH iteration.
    // inb(0x3C1) reads the register but does NOT toggle the flipflop,
    // so without a reset the next outb(0x3C0, i) would be a data write.
    for i in 0..21u8 {
        let _ = inb(0x3DA);
        outb(0x3C0, i);
        state.ac.set(i as usize, inb(0x3C1));
    }

    // Restore hardware AC to the program's tracked state. Always write the
    // latched index byte (carries the PAS bit, which the save loop above
    // clobbered to 0). Then, if the program is in index state, do one more
    // 0x3DA read to put the flipflop back.
    let _ = inb(0x3DA);
    outb(0x3C0, state.ac_index.get());
    if state.ac_pending_data.get() == 0 {
        let _ = inb(0x3DA);
    }

    crate::compact_dbg_println!("VGA save: seq4={:02X} gc5={:02X} gc6={:02X} crtc14={:02X} crtc17={:02X} ac10={:02X} misc={:02X} start={:04X} dacmask={:02X}",
        state.seq.get(4), state.gc.get(5), state.gc.get(6), state.crtc.get(0x14), state.crtc.get(0x17), state.ac.get(0x10), state.misc_output.get(),
        (state.crtc.get(0x0C) as u16) << 8 | state.crtc.get(0x0D) as u16,
        state.dac_mask.get());

    // QEMU VGA workaround: a conforming VGA's four flat plane reads are a
    // complete capture, but QEMU can expose a different backing interpretation
    // after chain-4 is disabled. Preserve its original CPU-visible A0000 stream
    // and use that to repair the corresponding plane bytes after the flat walk.
    let native_chain4 = if QEMU_COMPAT && matches!(
        state.classify_mode(),
        Some(vga::VgaMode::Mode13h)
    ) {
        let mut chained = alloc::vec![0u8; 0x10000];
        let graphics_window = (crate::LOW_MEM_BASE + 0xA0000) as *const u8;
        for (i, dst) in chained.iter_mut().enumerate() {
            *dst = unsafe { core::ptr::read_volatile(graphics_window.add(i)) };
        }
        Some(chained)
    } else {
        None
    };
    // QEMU VGA workaround: QEMU does not emulate odd/even memory addressing
    // correctly across the flat-planar capture below. Preserve the original
    // CPU-visible B8000 stream and use it to repair planes 0 and 1 afterward.
    // Correct hardware needs only the four flat plane reads.
    let native_text = if QEMU_COMPAT && matches!(
        state.classify_mode(),
        Some(vga::VgaMode::Text { .. })
    ) {
        let mut text = alloc::vec![0u8; 0x8000];
        let text_window = (crate::LOW_MEM_BASE + 0xB8000) as *const u8;
        unsafe { core::ptr::copy_nonoverlapping(text_window, text.as_mut_ptr(), text.len()); }
        Some(text)
    } else {
        None
    };

    // Blank the display for the rest of the save. The flat-planar
    // overrides below mis-interpret the current framebuffer if the
    // guest was in chain-4 / chain-2 / odd-even, so without screen-off
    // the user sees a brief frame of scrambled pixels.
    // SEQ Index 1 bit 5 = "Screen Off" — DAC output forced to 0
    // without touching any other register. Restored at the bottom.
    outb(0x3C4, 1); outb(0x3C5, state.seq.get(1) | 0x20);

    // Force flat planar mode for reading planes:
    // SEQ mem mode = sequential access (no chain-4, no odd/even)
    // GC mode = read mode 0, write mode 0
    // GC misc = graphics mode, A0000/64K window, no chain odd/even
    outb(0x3C4, 4); outb(0x3C5, 0x06);
    outb(0x3CE, 5); outb(0x3CF, 0x00);
    outb(0x3CE, 6); outb(0x3CF, 0x05);

    // The bulk reads below replace the hardware latches. Their original
    // values were captured through Cirrus CR22 above, or will be recovered by
    // restoring and destructively probing a BIOS checkpoint.
    //
    // Symptom without readbacks: a mode-X latch blit preempted between
    // its source read and destination write produces 4 wrong bytes when
    // the program resumes:
    //     mov al, [esi]   ; loads latches with src plane bytes
    //     <-- preempt here -->
    //     mov [edi], al   ; write mode 1: writes (wrong) latches to dst
    // The affected window is 1–2 instructions wide, so a lost latch
    // normally appears as one bad 4-byte stripe in one frame.
    // Read planes through the kernel-side low-memory mapping
    // (LOW_MEM_BASE + 0xA0000) so this works regardless of which
    // personality's user pages are currently mapped — Linux threads
    // don't have a 0xA0000 identity mapping at all, so a bare access
    // would fault when suspending shell.elf.
    let vga_window = (crate::LOW_MEM_BASE + 0xA0000) as *const u8;
    let layout = state.layout();
    let mut plane_bytes = alloc::vec![0u8; 65536];
    for plane in 0..4u8 {
        outb(0x3CE, 4); outb(0x3CF, plane);
        unsafe {
            core::ptr::copy_nonoverlapping(vga_window, plane_bytes.as_mut_ptr(), 65536);
        }
        for (offset, &byte) in plane_bytes.iter().enumerate() {
            state.planes[layout.index(plane as usize, offset)] = byte;
        }
    }
    if let Some(chained) = native_chain4.as_deref() {
        for (address, &byte) in chained.iter().enumerate() {
            state.planes[layout.index(address & 3, address >> 2)] = byte;
        }
    }
    if let Some(text) = native_text.as_deref() {
        for (address, &byte) in text.iter().enumerate() {
            state.planes[layout.index(address & 1, address >> 1)] = byte;
        }
    }
    // Registers were captured first, so the forced-flat read and repairs write
    // directly into the ordering implied by this exact saved VGA state.

    // Restore registers we temporarily changed (incl. SEQ[1] to unblank)
    outb(0x3C4, 1); outb(0x3C5, state.seq.get(1));
    outb(0x3C4, 4); outb(0x3C5, state.seq.get(4));
    outb(0x3CE, 4); outb(0x3CF, state.gc.get(4));
    outb(0x3CE, 5); outb(0x3CF, state.gc.get(5));
    outb(0x3CE, 6); outb(0x3CF, state.gc.get(6));
    // Restore the program's tracked index registers
    outb(0x3C4, state.seq_index.get());
    outb(0x3D4, state.crtc_index.get());
    outb(0x3CE, state.gc_index.get());

    // SeaVGABIOS traffic can bypass the trapped-port AC tracker, leaving its
    // PAS bit stale even though the outgoing owner was visibly scanning out.
    // The save boundary must be observational: a fork hands this still-live
    // adapter directly to its child, so repair QEMU's palette-enable latch
    // without touching registers, VRAM, palette or mode.
    if !state.ac_pas_valid {
        enable_palette_output(cap, state);
    }
}

/// Capture only the palette state shared by legacy VGA and indexed VBE.
/// Unlike [`save`], this never touches sequencer, CRTC, graphics-controller or
/// aperture state, so it is safe while a firmware VBE mode is scanning out.
pub fn save_dac(_cap: &crate::kernel::platform::VgaCap, state: &mut LegacyVgaState) {
    use crate::kernel::portio::{inb, outb};
    let dac_mask = inb(0x3C6);
    // QEMU's legacy VGA returns zero for the standard PEL-mask read even when
    // scanout is using the normal all-bits mask. Replaying that fabricated
    // zero during a display handoff makes every indexed VBE pixel select DAC
    // entry zero. A zero mask is therefore unknowable on this backend.
    state.dac_mask.set(if crate::kernel::platform::get().host
        == crate::kernel::platform::Host::Qemu
        && dac_mask == 0
    {
        0xFF
    } else {
        dac_mask
    });
    state.dac_index.set(inb(0x3C8));
    state.dac_state.set(inb(0x3C7));
    outb(0x3C7, 0);
    for i in 0..768 { state.dac.set(i, inb(0x3C9)); }
}

/// RetroOS VBE 4F09h over an indexed native mode. VBE palette entries are
/// B,G,R,reserved while the VGA DAC consumes R,G,B; components are six-bit.
pub fn set_vbe_palette(
    _cap: &crate::kernel::platform::VgaCap,
    start: u8,
    entries: &[u8],
) {
    debug_assert_eq!(entries.len() % 4, 0);
    use crate::kernel::portio::outb;
    outb(0x3C8, start);
    for entry in entries.chunks_exact(4) {
        outb(0x3C9, entry[2]);
        outb(0x3C9, entry[1]);
        outb(0x3C9, entry[0]);
    }
}

/// Program `state` back into the live card: registers, DAC, and plane
/// memory. Called while acquiring the physical lease, or when repainting an
/// owner that already holds it.
pub fn restore(_cap: &crate::kernel::platform::VgaCap, state: &LegacyVgaState) {
    if state.planes.is_empty() { return; }
    use crate::kernel::portio::{inb, outb};

    // Reset AC flipflop to known (index) state before any VGA register work.
    let _ = inb(0x3DA);

    // Blank the display for the entire mode-set so the user doesn't see
    // intermediate state — the prior mode's CRTC/AC/DAC settings vs. the
    // new mode's plane data is a parade of garbage otherwise. SEQ Index 1
    // bit 5 = "Screen Off" forces DAC output to 0 without touching any
    // other state. The full-mode SEQ restore below intentionally OR-s bit
    // 5 back in (so the rest of CRTC/GC/AC/DAC reprogramming stays dark);
    // an explicit final write of SEQ[1] unblanks once everything is set.
    outb(0x3C4, 1);
    outb(0x3C5, inb(0x3C5) | 0x20);

    // Step 1: Write planes in forced flat planar mode.
    // Need misc_output for clock source, but force sequential planar access.
    outb(0x3C4, 0); outb(0x3C5, 0x01); // sync reset
    outb(0x3C2, state.misc_output.get());
    outb(0x3C4, 2); outb(0x3C5, 0x0F); // map mask: all planes
    outb(0x3C4, 4); outb(0x3C5, 0x06); // mem mode: sequential, no chain-4
    outb(0x3C4, 0); outb(0x3C5, 0x03); // release reset
    outb(0x3CE, 5); outb(0x3CF, 0x00); // GC mode: write mode 0
    outb(0x3CE, 6); outb(0x3CF, 0x05); // GC misc: graphics, A0000/64K

    // Write planes through the kernel-side low-memory mapping (see
    // `save` for the rationale).
    let vga_window = (crate::LOW_MEM_BASE + 0xA0000) as *mut u8;
    let mut plane_bytes = alloc::vec![0u8; 65536];
    for plane in 0..4u8 {
        outb(0x3C4, 2); outb(0x3C5, 1 << plane);
        for (offset, byte) in plane_bytes.iter_mut().enumerate() {
            *byte = state.planes[state.layout().index(plane as usize, offset)];
        }
        unsafe { core::ptr::copy_nonoverlapping(plane_bytes.as_ptr(), vga_window, 65536); }
    }

    // Reload the guest's data latches (captured via Cirrus CR22 in
    // `save`): stage the four bytes at offset 0, one read
    // pulls all four into the latches, then put the real content back.
    // Writes never load latches and everything below Step 2 is port
    // I/O only, so the guest resumes with its blit state intact. Still
    // in forced flat-planar write mode 0 here, so the staging writes
    // land verbatim.
    {
        if state.latches_valid.get() != 0 {
            for plane in 0..4u8 {
                outb(0x3C4, 2); outb(0x3C5, 1 << plane);
                unsafe { core::ptr::write_volatile(vga_window, state.latches.get(plane as usize)); }
            }
            unsafe { let _ = core::ptr::read_volatile(vga_window as *const u8); }
            for plane in 0..4u8 {
                outb(0x3C4, 2); outb(0x3C5, 1 << plane);
                unsafe {
                    core::ptr::write_volatile(
                        vga_window,
                        state.planes[state.layout().index(plane as usize, 0)],
                    );
                }
            }
        }
    }

    // Step 2: Set target mode registers.
    // Bracket SEQ writes with sync reset so a dot-clock change in
    // misc_output/seq[1] doesn't glitch the sequencer mid-cycle.
    // Reverse iteration so SEQ[0] = state.seq.get(0) is the last write
    // and naturally acts as the release.
    outb(0x3C4, 0); outb(0x3C5, 0x01); // assert sync reset
    outb(0x3C2, state.misc_output.get());
    outb(0x3DA, state.feature_ctl.get()); // FCR (color mode write port)
    // SEQ restore: hold screen-off (bit 5) through SEQ[1] so the CRTC/AC/DAC
    // reprogramming below stays dark. The final explicit SEQ[1] write at
    // the end of this function unblanks.
    for i in (0..5u8).rev() {
        let v = if i == 1 { state.seq.get(1) | 0x20 } else { state.seq.get(i as usize) };
        outb(0x3C4, i); outb(0x3C5, v);
    }

    // CRTC — unlock first (clear protect bit in reg 0x11)
    outb(0x3D4, 0x11); outb(0x3D5, state.crtc.get(0x11) & 0x7F);
    for i in 0..25u8 { outb(0x3D4, i); outb(0x3D5, state.crtc.get(i as usize)); }
    // Graphics Controller
    for i in 0..9u8 { outb(0x3CE, i); outb(0x3CF, state.gc.get(i as usize)); }

    // QEMU VGA workaround corresponding to the save-side linear capture.
    // A conforming VGA is fully restored by the flat four-plane write above;
    // QEMU additionally needs the visible 64K replayed through chain-4 so its
    // backend performs the n&3 / n>>2 routing. Keep the screen blank and force
    // an unmodified write-mode-0 transfer, then restore the guest's registers.
    if QEMU_COMPAT
        && matches!(state.classify_mode(), Some(vga::VgaMode::Mode13h))
    {
        let mut chained = alloc::vec![0u8; 0x10000];
        for (address, byte) in chained.iter_mut().enumerate() {
            *byte = state.planes[state.layout().index(address & 3, address >> 2)];
        }

        outb(0x3C4, 2); outb(0x3C5, 0x0F); // all chain-selected planes enabled
        outb(0x3CE, 1); outb(0x3CF, 0x00); // disable set/reset
        outb(0x3CE, 3); outb(0x3CF, 0x00); // no rotate/ALU operation
        outb(0x3CE, 5); outb(0x3CF, state.gc.get(5) & !0x03); // write mode 0
        outb(0x3CE, 8); outb(0x3CF, 0xFF); // pass every CPU data bit

        let chained_window = (crate::LOW_MEM_BASE + 0xA0000) as *mut u8;
        for (i, &src) in chained.iter().enumerate() {
            unsafe { core::ptr::write_volatile(chained_window.add(i), src); }
        }

        outb(0x3C4, 2); outb(0x3C5, state.seq.get(2));
        for i in [1u8, 3, 5, 8] {
            outb(0x3CE, i); outb(0x3CF, state.gc.get(i as usize));
        }
    }

    // QEMU VGA workaround corresponding to the save-side B8000 capture. QEMU
    // does not reconstruct its odd/even CPU view correctly from the flat plane
    // write alone, so replay the visible page through the target text mode and
    // make QEMU perform the A0 plane selection itself. Correct VGA hardware
    // does not require this replay.
    //
    // Observed QEMU symptom: text cells restored by the flat plane write form
    // two interleaved column streams. Cells the guest writes through B8000
    // after the restore render correctly, isolating the error to QEMU's
    // reconstruction of the pre-existing odd/even text memory.
    if QEMU_COMPAT
        && matches!(state.classify_mode(), Some(vga::VgaMode::Text { .. }))
    {
        let mut text = alloc::vec![0u8; 0x8000];
        for (address, byte) in text.iter_mut().enumerate() {
            *byte = state.planes[
                state.layout().index(address & 1, address >> 1)
            ];
        }

        outb(0x3C4, 2); outb(0x3C5, 0x03); // char plane 0 + attribute plane 1
        outb(0x3CE, 1); outb(0x3CF, 0x00); // disable set/reset
        outb(0x3CE, 3); outb(0x3CF, 0x00); // no rotate/ALU operation
        outb(0x3CE, 5); outb(0x3CF, state.gc.get(5) & !0x03); // write mode 0
        outb(0x3CE, 8); outb(0x3CF, 0xFF); // pass every CPU data bit

        let text_window = (crate::LOW_MEM_BASE + 0xB8000) as *mut u8;
        for (i, &src) in text.iter().enumerate() {
            unsafe { core::ptr::write_volatile(text_window.add(i), src); }
        }

        outb(0x3C4, 2); outb(0x3C5, state.seq.get(2));
        for i in [1u8, 3, 5, 8] {
            outb(0x3CE, i); outb(0x3CF, state.gc.get(i as usize));
        }
    }
    // Attribute Controller — write all 21 registers
    let _ = inb(0x3DA);
    for i in 0..21u8 { outb(0x3C0, i); outb(0x3C0, state.ac.get(i as usize)); }
    // Restore the program's AC state. Same pattern as `save`.
    let _ = inb(0x3DA);
    let ac_index = if state.ac_pas_valid {
        state.ac_index.get()
    } else {
        // The adapter could not report PAS. A captured display owner is
        // restored visible; the invalidity remains explicit in LegacyVgaState
        // instead of leaking a platform quirk into ownership code.
        state.ac_index.get() | 0x20
    };
    let pending_data = state.ac_pending_data.get() != 0;
    outb(0x3C0, ac_index);
    if !pending_data {
        let _ = inb(0x3DA);
    }
    unsafe { AC = AcState { index: ac_index, pending_data }; }
    // DAC
    outb(0x3C6, state.dac_mask.get());
    outb(0x3C8, 0);
    for i in 0..768 { outb(0x3C9, state.dac.get(i)); }
    // Restore the program's DAC index latch + read/write mode.
    // dac_state bits[1:0]: 0x03 = read-mode (set via 0x3C7),
    //                      0x00 = write-mode (set via 0x3C8).
    if state.dac_state.get() & 3 == 3 {
        outb(0x3C7, state.dac_index.get());
    } else {
        outb(0x3C8, state.dac_index.get());
    }
    // Unblank: rewrite SEQ[1] with the saved (bit-5-cleared) value now
    // that CRTC/GC/AC/DAC are all loaded. Has to happen before the index
    // restore below, which sets SEQ index to whatever the program had.
    outb(0x3C4, 1); outb(0x3C5, state.seq.get(1));

    // Restore index registers
    outb(0x3C4, state.seq_index.get());
    outb(0x3D4, state.crtc_index.get());
    outb(0x3CE, state.gc_index.get());
}

/// Re-enable Attribute Controller palette output after a broken firmware
/// state restore. SeaVGABIOS/QEMU restores the AC address latch with PAS clear
/// even though the saved display was visible. The register contents and
/// flip-flop phase remain those of `state`; only the display-enable bit is
/// normalized at this ownership boundary.
pub fn enable_palette_output(
    _cap: &crate::kernel::platform::VgaCap,
    state: &LegacyVgaState,
) {
    use crate::kernel::portio::{inb, outb};
    let ac_state = AcState {
        index: state.ac_index.get() | 0x20,
        pending_data: state.ac_pending_data.get() != 0,
    };
    let _ = inb(0x3DA);
    outb(0x3C0, ac_state.index);
    if !ac_state.pending_data {
        let _ = inb(0x3DA);
    }
    unsafe { AC = ac_state; }
}

/// Restore only the DAC portion of a detached VBE display. Replaying the
/// legacy sequencer/CRTC register file after a firmware VBE mode set would
/// destroy that mode, but indexed VBE scanout still depends on this
/// palette and PEL mask.
pub fn restore_dac(_cap: &crate::kernel::platform::VgaCap, state: &LegacyVgaState) {
    use crate::kernel::portio::outb;
    outb(0x3C6, state.dac_mask.get());
    outb(0x3C8, 0);
    for &component in &state.dac.read() {
        outb(0x3C9, component);
    }
    if state.dac_state.get() & 3 == 3 {
        outb(0x3C7, state.dac_index.get());
    } else {
        outb(0x3C8, state.dac_index.get());
    }
}

/// A bounded hardware aperture. The driver establishes its mapping before
/// publication and retires its scanout workers before changing the mapping.
#[derive(Clone, Debug)]
pub(crate) struct FramebufferMemory {
    base: usize,
    len: usize,
    wide: bool,
    #[cfg(test)]
    test: Option<(alloc::sync::Arc<[core::sync::atomic::AtomicU8]>, usize)>,
}

impl FramebufferMemory {
    /// # Safety
    /// The entire range is a writable device mapping, kept live while in use.
    pub(crate) unsafe fn mapped(base: usize, len: usize, wide: bool) -> Self {
        assert_ne!(base, 0);
        assert!(base.checked_add(len).is_some());
        Self { base, len, wide, #[cfg(test)] test: None }
    }

    pub(crate) fn write(&self, offset: usize, bytes: &[u8]) {
        assert!(offset <= self.len && bytes.len() <= self.len - offset);
        if bytes.is_empty() { return; }
        #[cfg(test)]
        if let Some((memory, start)) = &self.test {
            for (cell, &byte) in memory[start + offset..].iter().zip(bytes) {
                cell.store(byte, core::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
        unsafe { copy_bytes(self.base + offset, bytes, self.wide); }
    }

    pub(crate) fn read(&self, offset: usize, bytes: &mut [u8]) {
        assert!(offset <= self.len && bytes.len() <= self.len - offset);
        #[cfg(test)]
        if let Some((memory, start)) = &self.test {
            for (byte, cell) in bytes.iter_mut().zip(&memory[start + offset..]) {
                *byte = cell.load(core::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = unsafe { ((self.base + offset + i) as *const u8).read_volatile() };
        }
    }

    pub(crate) fn clear(&self, offset: usize, len: usize) {
        assert!(offset <= self.len && len <= self.len - offset);
        #[cfg(test)]
        if let Some((memory, start)) = &self.test {
            for cell in &memory[start + offset..start + offset + len] {
                cell.store(0, core::sync::atomic::Ordering::Relaxed);
            }
            return;
        }
        if len == 0 { return; }
        #[cfg(target_arch = "x86")]
        unsafe { retroos_fb_clear(self.base + offset, len); }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("rep stosb",
                in("al") 0u8, inout("rcx") len => _, inout("rdi") self.base + offset => _,
                options(nostack, preserves_flags));
        }
    }

    #[cfg(test)]
    pub(crate) fn test(memory: alloc::sync::Arc<[core::sync::atomic::AtomicU8]>, start: usize, len: usize) -> Self {
        assert!(start <= memory.len() && len <= memory.len() - start);
        Self { base: 0, len, wide: false, test: Some((memory, start)) }
    }
}

pub(crate) fn mode13_framebuffer(_: &crate::kernel::platform::VgaCap) -> FramebufferMemory {
    unsafe { FramebufferMemory::mapped(crate::LOW_MEM_BASE + 0xA0000, 320 * 200, false) }
}

pub(crate) fn map_linear_framebuffer(
    _: &crate::kernel::platform::VgaCap, physical: u32, offset: usize, pages: usize,
    len: usize, policy: crate::kernel::platform::FramebufferMapPolicy,
) -> FramebufferMemory {
    assert!(offset.checked_add(len).is_some_and(|end| end <= pages * crate::PAGE_SIZE));
    crate::kernel::platform::map_kernel_physical(
        arch_abi::FB_WINDOW_BASE / crate::PAGE_SIZE, pages,
        u64::from(physical) / crate::PAGE_SIZE as u64, policy.flags,
    );
    unsafe { FramebufferMemory::mapped(arch_abi::FB_WINDOW_BASE + offset, len, policy.wide) }
}

/// Transfer between the card's linear aperture and the VGA model's RAM.
pub(crate) fn transfer_linear_vbe(
    cap: &crate::kernel::platform::VgaCap, mode: crate::kernel::platform::VbeMode,
    live: vga::memory::Memory<'_>, scratch: &mut [u8], to_card: bool,
) {
    let offset = mode.physical_base as usize % crate::PAGE_SIZE;
    let bytes = mode.framebuffer_bytes as usize;
    assert!(bytes <= live.len() && !scratch.is_empty());
    let pages = (offset + bytes).div_ceil(crate::PAGE_SIZE);
    let storage = map_linear_framebuffer(cap, mode.physical_base, offset, pages, bytes,
        crate::kernel::platform::FramebufferMapPolicy {
            flags: arch_abi::MAP_PHYS_CACHE_DISABLE | arch_abi::MAP_PHYS_FOREIGN,
            wide: false,
            slow: false,
        });
    for offset in (0..bytes).step_by(scratch.len()) {
        let count = scratch.len().min(bytes - offset);
        let chunk = &mut scratch[..count];
        let span = live.range(offset, count);
        if to_card {
            span.copy_to(chunk);
            storage.write(offset, chunk);
        } else {
            storage.read(offset, chunk);
            span.copy_from(chunk);
        }
    }
    crate::kernel::platform::unmap_kernel_pages(arch_abi::FB_WINDOW_BASE / crate::PAGE_SIZE, pages);
}

pub(crate) fn banked_framebuffer(
    _: &crate::kernel::platform::VgaCap, segment: u16, window: usize,
) -> Option<FramebufferMemory> {
    let base = usize::from(segment) * 16;
    if base < 0xA0000 || base.checked_add(window)? > 0xC0000 { return None; }
    // The kernel's permanent, uncached VGA mapping is independent of the
    // address space used to make the BIOS bank-switch call.
    Some(unsafe { FramebufferMemory::mapped(crate::LOW_MEM_BASE + base, window, false) })
}

/// # Safety
/// The destination must be a device range of at least `source.len()` bytes.
/// It must support dword stores and, when `wide` is set, SSE stores.
#[inline]
#[optimize(speed)]
unsafe fn copy_bytes(mut destination: usize, source: &[u8], wide: bool) {
    let head_len = if wide { destination.wrapping_neg() & 15 } else { 0 };
    let (head, source) = source.split_at(head_len.min(source.len()));
    for &byte in head {
        unsafe { (destination as *mut u8).write_volatile(byte); }
        destination += 1;
    }
    let dwords = source.len() / 4;
    #[cfg(target_arch = "x86")]
    unsafe {
        if wide && dwords != 0 {
            retroos_fb_copy32_wide(destination, source.as_ptr(), dwords);
        } else {
            retroos_fb_copy32(destination, source.as_ptr(), dwords);
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "rep movsd",
            inout("rcx") dwords => _,
            inout("rsi") source.as_ptr() => _,
            inout("rdi") destination => _,
            options(nostack, preserves_flags)
        );
    }
    let done = dwords * 4;
    for (i, &byte) in source[done..].iter().enumerate() {
        unsafe { ((destination + done + i) as *mut u8).write_volatile(byte); }
    }
}

#[cfg(target_arch = "x86")]
core::arch::global_asm!(
    r#"
    .global retroos_fb_clear
    .type retroos_fb_clear, @function
retroos_fb_clear:
    push edi
    mov edi, dword ptr [esp + 8]
    mov ecx, dword ptr [esp + 12]
    xor eax, eax
    cld
    rep stosb
    pop edi
    ret
    .size retroos_fb_clear, .-retroos_fb_clear

    .global retroos_fb_copy32
    .type retroos_fb_copy32, @function
retroos_fb_copy32:
    push esi
    push edi
    mov edi, dword ptr [esp + 12]
    mov esi, dword ptr [esp + 16]
    mov ecx, dword ptr [esp + 20]
    cld
    rep movsd
    pop edi
    pop esi
    ret
    .size retroos_fb_copy32, .-retroos_fb_copy32

    .global retroos_fb_copy32_wide
    .type retroos_fb_copy32_wide, @function
    /* Wide device-row copy: 16-byte non-temporal stores to the WC
     * framebuffer — four times fewer store instructions than rep movsd.
     * The kernel swaps FPU/SSE state only at thread switch, so the guest's
     * live XMM registers are resident here: xmm0 is spilled around the
     * copy. Head loop aligns the destination to 16 (movntdq requires it);
     * the one end-of-frame present sfence drains all row copies together. */
retroos_fb_copy32_wide:
    push esi
    push edi
    mov edi, dword ptr [esp + 12]
    mov esi, dword ptr [esp + 16]
    mov ecx, dword ptr [esp + 20]
    cld
    sub esp, 16
    movdqu [esp], xmm0
1:  test edi, 15
    jz 2f
    test ecx, ecx
    jz 4f
    movsd
    dec ecx
    jmp 1b
2:  mov eax, ecx
    shr eax, 2
    jz 4f
    and ecx, 3
3:  movdqu xmm0, [esi]
    movntdq [edi], xmm0
    add esi, 16
    add edi, 16
    dec eax
    jnz 3b
4:  rep movsd
    movdqu xmm0, [esp]
    add esp, 16
    pop edi
    pop esi
    ret
    .size retroos_fb_copy32_wide, .-retroos_fb_copy32_wide
"#
);

#[cfg(target_arch = "x86")]
unsafe extern "C" {
    fn retroos_fb_clear(dst: usize, bytes: usize);
    fn retroos_fb_copy32(dst: usize, src: *const u8, dwords: usize);
    fn retroos_fb_copy32_wide(dst: usize, src: *const u8, dwords: usize);
}
