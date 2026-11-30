//! Ring-3 async ISR loop & per-process PC chipset owner for `DOS.DLL`.
//!
//! `PcChipset` (`vPIC`, `vPIT`, `vKBD`, `vRTC`) lives in `DOS.DLL`'s own
//! per-process data (`DLL_CHIPSET_ADDR`). Ring 0 pushes raw events (timer tick,
//! keyboard scancode, VIP wakeup, temporary kernel SB/GUS IRQ lines) into
//! `UserEventRing` (`DLL_EVENT_RING_ADDR`) and, when not already in the ISR,
//! enters `user_irq_entry` (`DLL_IRQ_ENTRY_OFF`).

use core::arch::naked_asm;

use dos_abi::{
    DLL_CHIPSET_ADDR, DLL_EVENT_RING_ADDR, DLL_IRQ_CTX_ADDR, PM_VECTORS, ROM_SEG, ROM_SEL,
    ROM_VEC_OFF, USER_EV_HW_IRQ_CLEAR, USER_EV_HW_IRQ_RAISE, USER_EV_KEY, USER_EV_PIC_SYNC,
    USER_EV_TICK, USER_EV_VIP, UserEventRing,
};

use crate::{flat_read_u8, flat_read_u16, flat_read_u32, flat_write_u8, flat_write_u16, flat_write_u32, os_syscall5};

const SYS_SIGRETURN: u32 = 119;

const BDA_BASE: u32 = 0x0400;
const BDA_KB_FLAGS: u32 = BDA_BASE + 0x17;
const BDA_KB_FLAGS2: u32 = BDA_BASE + 0x18;
const BDA_KB_HEAD: u32 = BDA_BASE + 0x1A;
const BDA_KB_TAIL: u32 = BDA_BASE + 0x1C;
const BDA_KB_RING_FIRST: u16 = 0x001E;
const BDA_KB_RING_END: u16 = 0x003E;
const BDA_MOTOR_STAT: u32 = BDA_BASE + 0x3F;
const BDA_MOTOR_TO: u32 = BDA_BASE + 0x40;
const BDA_TICK_COUNT: u32 = BDA_BASE + 0x6C;
const BDA_KB_FLAGS3: u32 = BDA_BASE + 0x96;

/// Access the per-process `PcChipset` in `DOS.DLL` data, initializing it lazily
/// on first touch.
#[inline]
pub(crate) fn chipset_mut(now_ns: u64) -> &'static mut pc_chipset::PcChipset {
    let chip = unsafe { &mut *(DLL_CHIPSET_ADDR as *mut pc_chipset::PcChipset) };
    if chip.active == 0 {
        *chip = pc_chipset::PcChipset::new_at(now_ns, false);
    }
    chip
}

/// Fixed offset `0x0FD0`: Ring-0 → Ring-3 async ISR entry (`CS = USER_CS`).
/// Entered with `ECX = now_ns_lo`, `EDX = now_ns_hi`, `ESP = DLL_IRQ_STACK_TOP`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.irq_entry")]
pub unsafe extern "C" fn dos_user_irq_entry() -> ! {
    naked_asm!(
        "cld",
        "push edx",
        "push ecx",
        "call {handler}",
        "ud2",
        handler = sym user_irq_dispatch,
    );
}

const SC_NORMAL: [u8; 0x3A] = [
    0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 8, 9,
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', 13, 0,
    b'a', b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\',
    b'z', b'x', b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

const SC_SHIFT: [u8; 0x3A] = [
    0, 27, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 8, 0,
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', 13, 0,
    b'A', b'S', b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|',
    b'Z', b'X', b'C', b'V', b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];

const SC_NUMPAD: [u8; 13] = [
    b'7', b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1', b'2', b'3', b'0', b'.',
];

#[inline]
fn is_pm_vector_default(vec: u8) -> bool {
    let addr = PM_VECTORS + u32::from(vec) * 8;
    let off = unsafe { flat_read_u32(addr) };
    let sel = unsafe { flat_read_u16(addr + 4) };
    sel == ROM_SEL && off == u32::from(ROM_VEC_OFF) + u32::from(vec)
}

#[inline]
fn is_ivt_default(vec: u8) -> bool {
    unsafe { flat_read_u16(u32::from(vec) * 4 + 2) == ROM_SEG }
}

/// 32-bit default BIOS INT 08h (IRQ0): BDA tick count, motor timeout, EOI.
fn handle_default_int08_32(chip: &mut pc_chipset::PcChipset) {
    unsafe {
        let ticks = flat_read_u32(BDA_TICK_COUNT).wrapping_add(1);
        flat_write_u32(BDA_TICK_COUNT, ticks);
        let motor = flat_read_u8(BDA_MOTOR_TO);
        if motor != 0 {
            let next = motor - 1;
            flat_write_u8(BDA_MOTOR_TO, next);
            if next == 0 {
                let stat = flat_read_u8(BDA_MOTOR_STAT) & 0xF0;
                flat_write_u8(BDA_MOTOR_STAT, stat);
            }
        }
    }
    chip.vpic.master_ocw2(0x60);
}

/// 32-bit default BIOS INT 09h (IRQ1): port 0x60 -> BDA flags + ring -> EOI.
fn handle_default_int09_32(chip: &mut pc_chipset::PcChipset) {
    let sc = chip.vkbd.read_port60();
    let mut f1 = unsafe { flat_read_u8(BDA_KB_FLAGS) };
    let mut f2 = unsafe { flat_read_u8(BDA_KB_FLAGS2) };
    let mut f3 = unsafe { flat_read_u8(BDA_KB_FLAGS3) };

    if sc == 0xE0 {
        unsafe { flat_write_u8(BDA_KB_FLAGS3, f3 | 0x02) };
        chip.vpic.master_ocw2(0x61);
        return;
    }
    if sc == 0xE1 {
        chip.vpic.master_ocw2(0x61);
        return;
    }

    let e0 = (f3 & 0x02) != 0;
    f3 &= !0x02;
    let pressed = (sc & 0x80) == 0;
    let base = sc & 0x7F;

    match base {
        0x36 if !e0 => {
            if pressed { f1 |= 0x01; } else { f1 &= !0x01; }
        }
        0x2A if !e0 => {
            if pressed { f1 |= 0x02; } else { f1 &= !0x02; }
        }
        0x1D => {
            if e0 {
                if pressed { f3 |= 0x04; } else { f3 &= !0x04; }
            } else if pressed {
                f2 |= 0x01;
            } else {
                f2 &= !0x01;
            }
            if (f2 & 0x01) != 0 || (f3 & 0x04) != 0 { f1 |= 0x04; } else { f1 &= !0x04; }
        }
        0x38 => {
            if e0 {
                if pressed { f3 |= 0x08; } else { f3 &= !0x08; }
            } else if pressed {
                f2 |= 0x02;
            } else {
                f2 &= !0x02;
            }
            if (f2 & 0x02) != 0 || (f3 & 0x08) != 0 { f1 |= 0x08; } else { f1 &= !0x08; }
        }
        0x46 if pressed && !e0 => f1 ^= 0x10,
        0x45 if pressed && !e0 => f1 ^= 0x20,
        0x3A if pressed && !e0 => f1 ^= 0x40,
        0x52 if pressed => f1 ^= 0x80,
        _ => {}
    }

    unsafe {
        flat_write_u8(BDA_KB_FLAGS, f1);
        flat_write_u8(BDA_KB_FLAGS2, f2);
        flat_write_u8(BDA_KB_FLAGS3, f3);
    }

    if !pressed || matches!(base, 0x1D | 0x2A | 0x36 | 0x38 | 0x3A | 0x45 | 0x46) {
        chip.vpic.master_ocw2(0x61);
        return;
    }

    let shift = (f1 & 0x03) != 0;
    let ctrl = (f1 & 0x04) != 0;
    let alt = (f1 & 0x08) != 0;
    let num = (f1 & 0x20) != 0;
    let caps = (f1 & 0x40) != 0;

    let word: u16 = if alt {
        if (0x3B..=0x44).contains(&base) {
            u16::from(0x68 + (base - 0x3B)) << 8
        } else if base == 0x57 {
            0x8B00
        } else if base == 0x58 {
            0x8C00
        } else if e0 {
            if base == 0x1C { 0xE00D }
            else if base == 0x35 { 0xE02F }
            else { (u16::from(base) << 8) | 0xE0 }
        } else {
            u16::from(base) << 8
        }
    } else if e0 {
        if base == 0x1C { if ctrl { 0xE00A } else { 0xE00D } }
        else if base == 0x35 { 0xE02F }
        else { (u16::from(base) << 8) | 0xE0 }
    } else if (base as usize) < SC_NORMAL.len() {
        let mut ascii = if shift { SC_SHIFT[base as usize] } else { SC_NORMAL[base as usize] };
        if caps && ascii.is_ascii_lowercase() {
            ascii -= 32;
        } else if caps && ascii.is_ascii_uppercase() {
            ascii += 32;
        }
        if ctrl {
            ascii = if ascii.is_ascii_lowercase() { ascii - b'a' + 1 }
            else if ascii.is_ascii_uppercase() { ascii - b'A' + 1 }
            else if base == 0x1C { 10 }
            else if base == 0x0E { 127 }
            else if base == 0x1A { 27 }
            else if base == 0x2B { 28 }
            else if base == 0x1B { 29 }
            else if base == 0x07 { 30 }
            else if base == 0x0C { 31 }
            else { 0 };
        }
        (u16::from(base) << 8) | u16::from(ascii)
    } else if (0x47..=0x53).contains(&base) {
        let ascii = if base == 0x4A || base == 0x4E || (num && !shift) {
            SC_NUMPAD[(base - 0x47) as usize]
        } else {
            0
        };
        (u16::from(base) << 8) | u16::from(ascii)
    } else if (0x3B..=0x44).contains(&base) {
        if ctrl { u16::from(0x5E + (base - 0x3B)) << 8 }
        else if shift { u16::from(0x54 + (base - 0x3B)) << 8 }
        else { u16::from(base) << 8 }
    } else if base == 0x57 || base == 0x58 {
        u16::from(if base == 0x57 { 0x85u8 } else { 0x86u8 }) << 8
    } else {
        u16::from(base) << 8
    };

    if word != 0 {
        unsafe {
            let tail = flat_read_u16(BDA_KB_TAIL);
            let next = if tail + 2 >= BDA_KB_RING_END { BDA_KB_RING_FIRST } else { tail + 2 };
            let head = flat_read_u16(BDA_KB_HEAD);
            if next != head {
                flat_write_u16(BDA_BASE + u32::from(tail), word);
                flat_write_u16(BDA_KB_TAIL, next);
            }
        }
    }

    chip.vpic.master_ocw2(0x61);
}

/// If `irq`/`vec` is completely unhooked (both PM and RM), service it directly
/// in 32-bit Ring 3 with zero PM↔RM mode switches.
fn try_handle_default_irq_32(chip: &mut pc_chipset::PcChipset, irq: u8, vec: u8) -> bool {
    if !is_pm_vector_default(vec) || !is_ivt_default(vec) {
        return false;
    }
    match irq {
        0 => {
            // Respect IPX timer polling and real-mode INT 1Ch hooks.
            if unsafe { flat_read_u8(0x177B) } != 0 || !is_ivt_default(0x1C) {
                return false;
            }
            handle_default_int08_32(chip);
            true
        }
        1 => {
            // Respect real-mode INT 15h AH=4Fh keyboard intercept hooks.
            if !is_ivt_default(0x15) {
                return false;
            }
            handle_default_int09_32(chip);
            true
        }
        2..=7 => {
            if chip.sb_hw_present != 0 {
                return false;
            }
            chip.vpic.master_ocw2(0x20);
            true
        }
        8..=15 => {
            if chip.sb_hw_present != 0 {
                return false;
            }
            chip.vpic.slave_ocw2(0x20);
            chip.vpic.master_ocw2(0x20);
            true
        }
        _ => false,
    }
}

extern "C" fn user_irq_dispatch(now_ns_lo: u32, now_ns_hi: u32) -> ! {
    let now_ns = u64::from(now_ns_lo) | (u64::from(now_ns_hi) << 32);
    let chip = chipset_mut(now_ns);
    let ring = unsafe { &mut *(DLL_EVENT_RING_ADDR as *mut UserEventRing) };
    let ctx = unsafe { &mut *(DLL_IRQ_CTX_ADDR as *mut arch_abi::Regs) };

    // Drain every queued Ring-0 event in a loop before deciding IRQ delivery.
    while let Some((kind, payload)) = ring.pop() {
        match kind {
            USER_EV_TICK => {
                if (payload & 1) != 0 {
                    chip.sb_hw_present = 1;
                }
            }
            USER_EV_KEY => chip.vkbd.push(payload as u8),
            USER_EV_HW_IRQ_RAISE => chip.vpic.raise(payload as u8),
            USER_EV_HW_IRQ_CLEAR => chip.vpic.clear_request(payload as u8),
            USER_EV_VIP | USER_EV_PIC_SYNC => {}
            _ => {}
        }
    }

    if chip.vpit.take_pending_irqs(now_ns) > 0 {
        chip.vpic.raise(0);
    }
    if chip.vrtc.take_pending_irqs(now_ns) > 0 {
        chip.vpic.raise(8);
    }
    if !chip.vpic.in_service(1) && chip.vkbd.try_surface(now_ns) {
        chip.vpic.raise(1);
    }

    let vif = (ctx.frame.rflags & u64::from(arch_abi::eflags::VIF_FLAG)) != 0;
    let mut deliver_vec: u32 = 0xFFFF;
    loop {
        let Some(irq) = chip.vpic.peek() else {
            ctx.frame.rflags &= !u64::from(arch_abi::eflags::VIP_FLAG);
            break;
        };
        if !vif {
            ctx.frame.rflags |= u64::from(arch_abi::eflags::VIP_FLAG);
            break;
        }
        if irq == 1 && !chip.vkbd.has_data() {
            chip.vpic.clear_request(1);
            continue;
        }
        chip.vpic.ack(irq);
        let vec = if irq < 8 { 0x08 + irq } else { 0x70 + (irq - 8) };
        if try_handle_default_irq_32(chip, irq, vec) {
            continue;
        }
        ctx.frame.rflags &= !u64::from(arch_abi::eflags::VIP_FLAG);
        deliver_vec = u32::from(vec);
        break;
    }

    let dl = chip.next_deadline_ns();
    chip.set_armed_deadline_ns(dl);
    let (m_irr, _, _, s_irr, _, _) = chip.vpic.debug_state();
    let irr_mask = u32::from(m_irr) | (u32::from(s_irr) << 8);

    let _ = os_syscall5(
        SYS_SIGRETURN,
        4,
        deliver_vec,
        dl as u32,
        (dl >> 32) as u32,
        irr_mask,
    );
    unreachable!();
}
