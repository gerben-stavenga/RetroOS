//! Ring-3 Novell DOS IPX driver over the OS-agnostic `/dev/lan` datagram fd.
//!
//! All state lives in `DOS_DLL_DATA_BASE` (`DLL_IPX_STATE_ADDR`, zero-initialized
//! by the kernel when setting up the DOS data pages). Zero heap allocation.

use dos_abi::{
    DLL_CURRENT_PSP_ADDR, DLL_IPX_STATE_ADDR, LOWMEM_IPX_ESR_ADDR, ROM_SEG,
    ROM_VM86_IPX_FAR_OFF,
};

use crate::{
    SYS_CLOCK_GETTIME, SYS_CLOSE, SYS_OPEN, SYS_READ, SYS_WRITE, flat_read_u16, flat_read_u32,
    flat_read_u8, flat_write_u16, flat_write_u8, os_syscall3,
};

const HEADER: usize = 30;
const MAX_PACKET: usize = 1424;
const MAX_SOCKETS: usize = 150;
const MAX_PENDING: usize = 256;
const SUCCESS: u8 = 0;
const CANCELLED: u8 = 0xFC;
const MALFORMED: u8 = 0xFD;
const FAILURE: u8 = 0xFF;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Far {
    segment: u16,
    offset: u16,
}

impl Far {
    #[inline]
    fn linear(self) -> u32 {
        ((self.segment as u32) << 4) + (self.offset as u32)
    }

    #[inline]
    fn valid(self, len: usize) -> bool {
        (self.offset as usize) + len <= 0x10000 && (self.linear() as usize) + len <= 0xA0000
    }

    #[inline]
    fn byte(self, offset: u32) -> u8 {
        unsafe { flat_read_u8(self.linear() + offset) }
    }

    #[inline]
    fn word(self, offset: u32) -> u16 {
        unsafe { flat_read_u16(self.linear() + offset) }
    }

    #[inline]
    fn put(self, offset: u32, value: u8) {
        unsafe { flat_write_u8(self.linear() + offset, value) }
    }

    #[inline]
    fn esr(self) -> Far {
        Far {
            offset: self.word(4),
            segment: self.word(6),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Socket {
    number: u16,
    owner: u16,
    persistent: u8,
    _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Pending {
    ecb: Far,
    socket: u16,
    owner: u16,
    has_deadline: u8,
    _pad: [u8; 7],
    deadline_ms: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Completion {
    ecb: Far,
    esr: Far,
    owner: u16,
    event: u8,
    _pad: u8,
}

#[repr(C)]
struct IpxState {
    /// `0` = detached; `fd + 1` = open `/dev/lan` descriptor.
    fd_plus_1: u32,
    address: [u8; 10],
    socket_count: u16,
    pending_count: u16,
    comp_head: u16,
    comp_len: u16,
    _pad: u16,
    sockets: [Socket; MAX_SOCKETS],
    pending: [Pending; MAX_PENDING],
    completed: [Completion; MAX_PENDING],
}

const _: () = assert!(core::mem::size_of::<IpxState>() <= 0x3000);

#[inline]
fn state_mut() -> &'static mut IpxState {
    unsafe { &mut *(DLL_IPX_STATE_ADDR as *mut IpxState) }
}

fn now_ms() -> u64 {
    let mut ts = [0u32; 2];
    let _ = os_syscall3(SYS_CLOCK_GETTIME, 0, ts.as_mut_ptr() as u32, 0);
    (ts[0] as u64) * 1000 + (ts[1] as u64) / 1_000_000
}

fn valid_packet(packet: &[u8]) -> bool {
    (HEADER..=MAX_PACKET).contains(&packet.len())
        && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len()
}

fn collect_fragments(ecb: Far, out: &mut [(Far, usize); 32]) -> Option<usize> {
    if !ecb.valid(36) {
        return None;
    }
    let count = ecb.word(34) as usize;
    if !(1..=32).contains(&count) || !ecb.valid(36 + count * 6) {
        return None;
    }
    let mut total = 0usize;
    for i in 0..count {
        let off = (36 + i * 6) as u32;
        let addr = Far {
            offset: ecb.word(off),
            segment: ecb.word(off + 2),
        };
        let len = ecb.word(off + 4) as usize;
        total += len;
        if !addr.valid(len) || total > MAX_PACKET {
            return None;
        }
        out[i] = (addr, len);
    }
    Some(count)
}

impl IpxState {
    #[inline]
    fn ready(&self) -> bool {
        self.fd_plus_1 != 0
    }

    fn push_completion(&mut self, c: Completion) {
        if (self.comp_len as usize) >= MAX_PENDING {
            return;
        }
        let tail = ((self.comp_head as usize) + (self.comp_len as usize)) % MAX_PENDING;
        self.completed[tail] = c;
        self.comp_len += 1;
    }

    fn finish(&mut self, request: Pending, code: u8) {
        request.ecb.put(9, code);
        request.ecb.put(8, 0);
        let esr = request.ecb.esr();
        if esr.segment != 0 || esr.offset != 0 {
            self.push_completion(Completion {
                ecb: request.ecb,
                esr,
                owner: request.owner,
                event: request.has_deadline,
                _pad: 0,
            });
        }
    }

    fn detach_local(&mut self) {
        if self.fd_plus_1 != 0 {
            let fd = self.fd_plus_1 - 1;
            let _ = os_syscall3(SYS_CLOSE, fd, 0, 0);
            self.fd_plus_1 = 0;
        }
        self.address = [0; 10];
        let mut i = 0usize;
        while i < self.pending_count as usize {
            let req = self.pending[i];
            self.finish(req, CANCELLED);
            i += 1;
        }
        self.pending_count = 0;
        self.socket_count = 0;
    }

    fn ensure_attached(&mut self) {
        if self.fd_plus_1 != 0 {
            return;
        }
        let path = b"/dev/lan";
        let fd = os_syscall3(SYS_OPEN, path.as_ptr() as u32, path.len() as u32, 2);
        if fd < 0 {
            return;
        }
        let mut addr = [0u8; 10];
        let n = os_syscall3(SYS_READ, fd as u32, addr.as_mut_ptr() as u32, 10);
        if n != 10 {
            let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
            return;
        }
        self.fd_plus_1 = (fd as u32) + 1;
        self.address = addr;
        unsafe { flat_write_u8(LOWMEM_IPX_ESR_ADDR + 11, 1) };
    }

    fn poll(&mut self) {
        self.ensure_attached();
        if self.fd_plus_1 == 0 {
            return;
        }
        let fd = self.fd_plus_1 - 1;
        let mut pkt = [0u8; MAX_PACKET];
        for _ in 0..32 {
            let n = os_syscall3(SYS_READ, fd, pkt.as_mut_ptr() as u32, MAX_PACKET as u32);
            if n < 0 {
                // Session invalidated (-ENODEV) — detach and try re-attaching.
                self.detach_local();
                self.ensure_attached();
                return;
            }
            if n == 0 {
                break;
            }
            let len = n as usize;
            let packet = &pkt[..len];
            if !valid_packet(packet) {
                continue;
            }
            if packet[6..10] != self.address[..4]
                || (packet[10..16] != self.address[4..] && packet[10..16] != [0xFF; 6])
            {
                continue;
            }
            let socket = u16::from_be_bytes([packet[16], packet[17]]);
            let mut found: Option<usize> = None;
            for i in 0..self.pending_count as usize {
                let p = self.pending[i];
                if p.has_deadline == 0 && p.socket == socket {
                    found = Some(i);
                    break;
                }
            }
            if let Some(idx) = found {
                let request = self.remove_pending(idx);
                let mut frags = [(Far { segment: 0, offset: 0 }, 0usize); 32];
                let code = match collect_fragments(request.ecb, &mut frags) {
                    Some(cnt) => {
                        let mut total = 0usize;
                        for f in &frags[..cnt] {
                            total += f.1;
                        }
                        if total >= packet.len() {
                            let mut offset = 0usize;
                            for &(dest, flen) in &frags[..cnt] {
                                let count = flen.min(packet.len() - offset);
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        packet.as_ptr().add(offset),
                                        dest.linear() as *mut u8,
                                        count,
                                    );
                                }
                                offset += count;
                                if offset == packet.len() {
                                    break;
                                }
                            }
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    packet.as_ptr().add(22),
                                    (request.ecb.linear() + 28) as *mut u8,
                                    6,
                                );
                            }
                            SUCCESS
                        } else {
                            MALFORMED
                        }
                    }
                    None => MALFORMED,
                };
                self.finish(request, code);
            }
        }
        let now = now_ms();
        let mut i = 0usize;
        while i < self.pending_count as usize {
            if self.pending[i].has_deadline != 0 && self.pending[i].deadline_ms <= now {
                let request = self.remove_pending(i);
                self.finish(request, SUCCESS);
            } else {
                i += 1;
            }
        }
    }

    fn remove_pending(&mut self, idx: usize) -> Pending {
        let req = self.pending[idx];
        let last = (self.pending_count as usize) - 1;
        for j in idx..last {
            self.pending[j] = self.pending[j + 1];
        }
        self.pending_count -= 1;
        req
    }

    fn has_pending_ecb(&self, ecb: Far) -> bool {
        for i in 0..self.pending_count as usize {
            if self.pending[i].ecb == ecb {
                return true;
            }
        }
        false
    }

    fn has_completed_ecb(&self, ecb: Far) -> bool {
        for i in 0..self.comp_len as usize {
            let idx = ((self.comp_head as usize) + i) % MAX_PENDING;
            if self.completed[idx].ecb == ecb {
                return true;
            }
        }
        false
    }

    fn close_socket(&mut self, number: u16) {
        let mut w = 0usize;
        for i in 0..self.socket_count as usize {
            if self.sockets[i].number != number {
                self.sockets[w] = self.sockets[i];
                w += 1;
            }
        }
        self.socket_count = w as u16;
        let mut i = 0usize;
        while i < self.pending_count as usize {
            if self.pending[i].socket == number {
                let req = self.remove_pending(i);
                req.ecb.put(9, CANCELLED);
                req.ecb.put(8, 0);
            } else {
                i += 1;
            }
        }
        // Filter completed queue for this socket.
        let mut kept = [Completion {
            ecb: Far { segment: 0, offset: 0 },
            esr: Far { segment: 0, offset: 0 },
            owner: 0,
            event: 0,
            _pad: 0,
        }; MAX_PENDING];
        let mut kw = 0usize;
        for j in 0..self.comp_len as usize {
            let idx = ((self.comp_head as usize) + j) % MAX_PENDING;
            let c = self.completed[idx];
            let sock = u16::from_be_bytes([c.ecb.byte(10), c.ecb.byte(11)]);
            if sock != number {
                kept[kw] = c;
                kw += 1;
            }
        }
        for j in 0..kw {
            self.completed[j] = kept[j];
        }
        self.comp_head = 0;
        self.comp_len = kw as u16;
    }
}

/// `INT 2Fh AX=7A00h`: IPX installation check.
pub(crate) fn discover(eax: &mut u32, edi: &mut u32, es: &mut u16) {
    let state = state_mut();
    state.poll();
    if state.ready() {
        *eax = (*eax & !0xFF) | 0xFF;
        *es = ROM_SEG;
        *edi = (*edi & !0xFFFF) | (ROM_VM86_IPX_FAR_OFF as u32);
    } else {
        *eax &= !0xFF;
    }
}

/// `INT 7Ah` / `CALL FAR [driver]`: IPX API dispatch.
#[allow(clippy::too_many_arguments)]
pub(crate) fn api(
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
    esi: &mut u32,
    edi: &mut u32,
    es: u16,
) {
    let owner = unsafe { flat_read_u16(DLL_CURRENT_PSP_ADDR) };
    let state = state_mut();
    state.poll();
    if !state.ready() {
        *eax = (*eax & !0xFF) | (FAILURE as u32);
        return;
    }
    let ecb = Far {
        segment: es,
        offset: (*esi & 0xFFFF) as u16,
    };
    let bx = (*ebx & 0xFFFF) as u16;
    match bx {
        0 => {
            let mut number = ((*edx & 0xFFFF) as u16).swap_bytes();
            if (state.socket_count as usize) >= MAX_SOCKETS {
                *eax = (*eax & !0xFF) | 0xFE;
                return;
            }
            if number == 0 {
                let mut cand = 0x4002u16;
                while cand < 0x8000 {
                    let mut used = false;
                    for i in 0..state.socket_count as usize {
                        if state.sockets[i].number == cand {
                            used = true;
                            break;
                        }
                    }
                    if !used {
                        number = cand;
                        break;
                    }
                    cand += 1;
                }
            }
            for i in 0..state.socket_count as usize {
                if state.sockets[i].number == number {
                    *eax = (*eax & !0xFF) | 0xFF;
                    return;
                }
            }
            let idx = state.socket_count as usize;
            state.sockets[idx] = Socket {
                number,
                owner,
                persistent: u8::from((*eax & 0xFF) == 0xFF),
                _pad: 0,
            };
            state.socket_count += 1;
            *edx = (*edx & !0xFFFF) | (number.swap_bytes() as u32);
            *eax = (*eax & !0xFF) | (SUCCESS as u32);
        }
        1 => {
            state.close_socket(((*edx & 0xFFFF) as u16).swap_bytes());
        }
        2 => {
            let dest = Far {
                segment: es,
                offset: (*edi & 0xFFFF) as u16,
            };
            if !ecb.valid(10) || !dest.valid(6) {
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (ecb.linear() + 4) as *const u8,
                    dest.linear() as *mut u8,
                    6,
                );
            }
            *ecx = (*ecx & !0xFFFF) | 1;
            *eax = (*eax & !0xFF) | (SUCCESS as u32);
        }
        3..=7 => {
            if !ecb.valid(36) {
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            }
            if bx == 6 {
                let mut found: Option<usize> = None;
                for i in 0..state.pending_count as usize {
                    if state.pending[i].ecb == ecb {
                        found = Some(i);
                        break;
                    }
                }
                if let Some(idx) = found {
                    let req = state.remove_pending(idx);
                    state.finish(req, CANCELLED);
                    *eax = (*eax & !0xFF) | (SUCCESS as u32);
                } else {
                    *eax = (*eax & !0xFF) | 0xF9;
                }
                return;
            }
            let socket = u16::from_be_bytes([ecb.byte(10), ecb.byte(11)]);
            if state.has_pending_ecb(ecb)
                || state.has_completed_ecb(ecb)
                || (state.pending_count as usize) + (state.comp_len as usize) >= MAX_PENDING
            {
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            }
            let mut request = Pending {
                ecb,
                socket,
                owner,
                has_deadline: 0,
                _pad: [0; 7],
                deadline_ms: 0,
            };
            if bx == 5 || bx == 7 {
                let ticks = (*eax & 0xFFFF) as u64;
                let delay = (ticks * 65536 * 1000).div_ceil(1_193_182);
                request.has_deadline = 1;
                request.deadline_ms = now_ms().saturating_add(delay);
                ecb.put(8, 0xFD);
                let idx = state.pending_count as usize;
                state.pending[idx] = request;
                state.pending_count += 1;
                *eax = (*eax & !0xFF) | (SUCCESS as u32);
                return;
            }
            let mut sock_open = false;
            for i in 0..state.socket_count as usize {
                if state.sockets[i].number == socket {
                    sock_open = true;
                    break;
                }
            }
            if !sock_open {
                state.finish(request, FAILURE);
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            }
            let mut frags = [(Far { segment: 0, offset: 0 }, 0usize); 32];
            let Some(cnt) = collect_fragments(ecb, &mut frags) else {
                state.finish(request, MALFORMED);
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            };
            if bx == 4 {
                ecb.put(8, 0xFE);
                let idx = state.pending_count as usize;
                state.pending[idx] = request;
                state.pending_count += 1;
                *eax = (*eax & !0xFF) | (SUCCESS as u32);
                return;
            }
            // BX=3: IPXSendPacket. Pack `[dest_node: 6][ipx_packet...]` for `/dev/lan`.
            let mut tx = [0u8; 6 + MAX_PACKET];
            let mut plen = 0usize;
            for &(src, flen) in &frags[..cnt] {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src.linear() as *const u8,
                        tx.as_mut_ptr().add(6 + plen),
                        flen,
                    );
                }
                plen += flen;
            }
            if plen < HEADER {
                state.finish(request, MALFORMED);
                *eax = (*eax & !0xFF) | (FAILURE as u32);
                return;
            }
            let pkt = &mut tx[6..6 + plen];
            let len16 = plen as u16;
            pkt[0] = 0xFF;
            pkt[1] = 0xFF;
            pkt[2..4].copy_from_slice(&len16.to_be_bytes());
            pkt[4] = 0;
            pkt[18..28].copy_from_slice(&state.address);
            pkt[28..30].copy_from_slice(&socket.to_be_bytes());
            let mut dest = [0u8; 6];
            dest.copy_from_slice(&pkt[10..16]);
            tx[0..6].copy_from_slice(&dest);
            let fd = state.fd_plus_1 - 1;
            let rc = os_syscall3(SYS_WRITE, fd, tx.as_ptr() as u32, (6 + plen) as u32);
            let code = if rc >= 0 { SUCCESS } else { FAILURE };
            state.finish(request, code);
            *eax = (*eax & !0xFF) | (code as u32);
        }
        8 => {
            let ticks = unsafe { flat_read_u32(0x046C) } as u16;
            *eax = (*eax & !0xFFFF) | (ticks as u32);
        }
        9 => {
            if ecb.valid(10) {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        state.address.as_ptr(),
                        ecb.linear() as *mut u8,
                        10,
                    );
                }
            } else {
                *eax = (*eax & !0xFF) | (FAILURE as u32);
            }
        }
        0x0A | 0x0B => {}
        0x0D | 0x1A => {
            *eax = (*eax & !0xFFFF) | (MAX_PACKET as u32);
            *ecx &= !0xFFFF;
        }
        0x10 => *eax &= !0xFF, // SPX not installed.
        _ => *eax = (*eax & !0xFF) | (FAILURE as u32),
    }
}

/// Periodic timer-tick poll (`vec == 0xFB` from `rm_vm86_int08` when IPX is active).
pub(crate) fn timer_poll() {
    state_mut().poll();
}

/// If a completed ESR is queued and guest `IF=1` and we are not already inside
/// an ESR, stage the ESR handoff block in `LowMem` (`LOWMEM_IPX_ESR_ADDR`) and
/// return `true` so `rm_bridge.asm` invokes it in 16-bit real mode.
pub(crate) fn stage_next_esr(guest_flags: u32) -> bool {
    if (guest_flags & 0x0200) == 0 {
        return false;
    }
    if unsafe { flat_read_u8(LOWMEM_IPX_ESR_ADDR + 10) } != 0 {
        return false;
    }
    let state = state_mut();
    if state.comp_len == 0 {
        return false;
    }
    let idx = state.comp_head as usize;
    let done = state.completed[idx];
    state.comp_head = ((idx + 1) % MAX_PENDING) as u16;
    state.comp_len -= 1;
    unsafe {
        flat_write_u16(LOWMEM_IPX_ESR_ADDR, done.esr.offset);
        flat_write_u16(LOWMEM_IPX_ESR_ADDR + 2, done.esr.segment);
        flat_write_u16(LOWMEM_IPX_ESR_ADDR + 4, done.ecb.offset);
        flat_write_u16(LOWMEM_IPX_ESR_ADDR + 6, done.ecb.segment);
        flat_write_u8(LOWMEM_IPX_ESR_ADDR + 8, if done.event != 0 { 0x00 } else { 0xFF });
        flat_write_u8(LOWMEM_IPX_ESR_ADDR + 9, 1);
    }
    true
}
