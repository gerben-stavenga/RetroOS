//! Single-source-of-truth DOS Memory Control Block (MCB) chain allocator.
//!
//! Shared between Ring-3 `DOS.DLL` (flat pointer `McbMem`) and the kernel
//! (`Core` `McbMem` for `EXEC` / `load_exe` / `load_com` / `terminate` / Win16).
//! The MCB headers in conventional memory (`[first_mcb_seg .. 0xA000)`) are the
//! sole ledger — there is no duplicate kernel `Vec<DosMemBlock>`.

/// Top of conventional memory in paragraphs (640 KiB).
pub const CONV_MEM_TOP: u16 = 0xA000;
const MAX_MCB_STEPS: usize = 4096;

/// Minimal byte/word memory interface over the guest's low 1 MiB.
pub trait McbMem {
    fn read_u8(&self, linear: u32) -> u8;
    fn read_u16(&self, linear: u32) -> u16;
    fn write_u8(&mut self, linear: u32, val: u8);
    fn write_u16(&mut self, linear: u32, val: u16);
}

#[derive(Clone, Copy)]
struct McbHeader {
    sig: u8,
    owner: u16,
    paras: u16,
}

#[inline]
fn read_mcb<M: McbMem>(mem: &M, mcb_seg: u16) -> Option<McbHeader> {
    if mcb_seg >= CONV_MEM_TOP {
        return None;
    }
    let addr = u32::from(mcb_seg) << 4;
    let sig = mem.read_u8(addr);
    if sig != b'M' && sig != b'Z' {
        return None;
    }
    Some(McbHeader {
        sig,
        owner: mem.read_u16(addr + 1),
        paras: mem.read_u16(addr + 3),
    })
}

/// Write only structural MCB bytes `0..5` (`sig`, `owner`, `paras`).
/// Never clear bytes `5..15`: callers resizing a block (`AH=4Ah`) may have
/// live stack frames in the trailing bytes of the new free MCB paragraph.
#[inline]
fn write_mcb<M: McbMem>(mem: &mut M, mcb_seg: u16, h: McbHeader) {
    let addr = u32::from(mcb_seg) << 4;
    mem.write_u8(addr, h.sig);
    mem.write_u16(addr + 1, h.owner);
    mem.write_u16(addr + 3, h.paras);
}

/// Coalesce a free MCB (`owner == 0`) with any immediately following free MCBs.
fn coalesce_free_forward<M: McbMem>(mem: &mut M, mcb_seg: u16, mut h: McbHeader) -> McbHeader {
    let mut steps = 0;
    while h.sig == b'M' && steps < MAX_MCB_STEPS {
        let Some(next_seg) = mcb_seg.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            break;
        };
        let Some(next) = read_mcb(mem, next_seg) else {
            break;
        };
        if next.owner != 0 {
            break;
        }
        let Some(combined) = h.paras.checked_add(1).and_then(|p| p.checked_add(next.paras)) else {
            break;
        };
        h.paras = combined;
        h.sig = next.sig;
        write_mcb(mem, mcb_seg, h);
        steps += 1;
    }
    h
}

/// Initialize a fresh single-free-MCB chain from `first_mcb_seg` up to `0xA000`.
pub fn reset<M: McbMem>(mem: &mut M, first_mcb_seg: u16) {
    if first_mcb_seg < CONV_MEM_TOP {
        let paras = CONV_MEM_TOP - first_mcb_seg - 1;
        write_mcb(mem, first_mcb_seg, McbHeader { sig: b'Z', owner: 0, paras });
    }
}

/// Allocate `need` data paragraphs (`INT 21h AH=48h`), returning `Ok(data_seg)`
/// or `Err(largest_available_paras)`.
pub fn alloc<M: McbMem>(
    mem: &mut M,
    first_mcb_seg: u16,
    owner: u16,
    need: u16,
    strategy: u16,
) -> Result<u16, u16> {
    let mode = strategy & 0x03; // 0=first fit, 1=best fit, 2=last fit
    let mut cur = first_mcb_seg;
    let mut max_data = 0u16;
    let mut best: Option<(u16, McbHeader)> = None;

    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else {
            break;
        };
        if h.owner == 0 {
            h = coalesce_free_forward(mem, cur, h);
            if h.paras > max_data {
                max_data = h.paras;
            }
            if h.paras >= need {
                match mode {
                    1 => {
                        if best.is_none_or(|(_, bh)| h.paras < bh.paras) {
                            best = Some((cur, h));
                        }
                    }
                    2 => {
                        best = Some((cur, h));
                    }
                    _ => {
                        best = Some((cur, h));
                        break;
                    }
                }
            }
        }
        if h.sig == b'Z' {
            break;
        }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            break;
        };
        cur = next;
    }

    let Some((mcb_seg, h)) = best else {
        return Err(max_data);
    };
    // Quirk preserved from MS-DOS: AH=48h BX=0 succeeds without recording a block.
    if need == 0 {
        return Ok(mcb_seg.wrapping_add(1));
    }
    let eff_owner = if owner != 0 { owner } else { 8 };
    if h.paras > need {
        if mode == 2 {
            // Last fit: allocate at the top of the free block.
            let left_paras = h.paras - need - 1;
            let alloc_mcb = mcb_seg + 1 + left_paras;
            write_mcb(mem, mcb_seg, McbHeader { sig: b'M', owner: 0, paras: left_paras });
            write_mcb(mem, alloc_mcb, McbHeader { sig: h.sig, owner: eff_owner, paras: need });
            return Ok(alloc_mcb.wrapping_add(1));
        }
        let rem_mcb = mcb_seg + 1 + need;
        let rem_paras = h.paras - need - 1;
        write_mcb(mem, mcb_seg, McbHeader { sig: b'M', owner: eff_owner, paras: need });
        write_mcb(mem, rem_mcb, McbHeader { sig: h.sig, owner: 0, paras: rem_paras });
    } else {
        write_mcb(mem, mcb_seg, McbHeader { sig: h.sig, owner: eff_owner, paras: h.paras });
    }
    Ok(mcb_seg.wrapping_add(1))
}

/// Free the block at `data_seg` (`INT 21h AH=49h`), coalescing adjacent free blocks.
pub fn free<M: McbMem>(mem: &mut M, first_mcb_seg: u16, data_seg: u16) -> Result<(), u16> {
    let Some(target) = data_seg.checked_sub(1) else {
        return Err(9);
    };
    let mut cur = first_mcb_seg;
    let mut prev_free: Option<(u16, McbHeader)> = None;

    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else {
            return Err(7);
        };
        if cur == target {
            if h.owner == 0 {
                return Err(9);
            }
            h.owner = 0;
            write_mcb(mem, cur, h);
            let merged = coalesce_free_forward(mem, cur, h);
            if let Some((p_seg, mut p_h)) = prev_free {
                if let Some(combined) = p_h.paras.checked_add(1).and_then(|p| p.checked_add(merged.paras)) {
                    p_h.paras = combined;
                    p_h.sig = merged.sig;
                    write_mcb(mem, p_seg, p_h);
                }
            }
            return Ok(());
        }
        if h.sig == b'Z' {
            break;
        }
        prev_free = if h.owner == 0 { Some((cur, h)) } else { None };
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            break;
        };
        cur = next;
    }
    Err(9)
}

/// Resize the block at `data_seg` to `new_paras` (`INT 21h AH=4Ah`).
/// Returns `Ok(())` or `Err((dos_err, max_available_paras))`.
pub fn resize<M: McbMem>(
    mem: &mut M,
    first_mcb_seg: u16,
    data_seg: u16,
    new_paras: u16,
) -> Result<(), (u16, u16)> {
    let Some(target) = data_seg.checked_sub(1) else {
        return Err((9, 0));
    };
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(h) = read_mcb(mem, cur) else {
            return Err((7, 0));
        };
        if cur == target {
            if h.owner == 0 {
                return Err((9, 0));
            }
            // Coalesce any immediately following free MCBs to compute max size.
            let mut avail = h.paras;
            let mut tail_sig = h.sig;
            let mut scan_seg = cur;
            let mut scan_paras = h.paras;
            let mut steps = 0;
            while tail_sig == b'M' && steps < MAX_MCB_STEPS {
                let Some(next_seg) = scan_seg.checked_add(1).and_then(|s| s.checked_add(scan_paras)) else {
                    break;
                };
                let Some(next) = read_mcb(mem, next_seg) else {
                    break;
                };
                if next.owner != 0 {
                    break;
                }
                let Some(combined) = avail.checked_add(1).and_then(|p| p.checked_add(next.paras)) else {
                    break;
                };
                avail = combined;
                tail_sig = next.sig;
                scan_seg = next_seg;
                scan_paras = next.paras;
                steps += 1;
            }
            if new_paras > avail {
                // Leave original block intact; coalesce the trailing free block if any.
                if avail > h.paras {
                    let rem_seg = cur + 1 + h.paras;
                    let rem_paras = avail - h.paras - 1;
                    write_mcb(mem, rem_seg, McbHeader { sig: tail_sig, owner: 0, paras: rem_paras });
                }
                return Err((8, avail));
            }
            if new_paras < avail {
                let rem_seg = cur + 1 + new_paras;
                let rem_paras = avail - new_paras - 1;
                write_mcb(mem, cur, McbHeader { sig: b'M', owner: h.owner, paras: new_paras });
                write_mcb(mem, rem_seg, McbHeader { sig: tail_sig, owner: 0, paras: rem_paras });
            } else {
                write_mcb(mem, cur, McbHeader { sig: tail_sig, owner: h.owner, paras: new_paras });
            }
            return Ok(());
        }
        if h.sig == b'Z' {
            break;
        }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            break;
        };
        cur = next;
    }
    Err((9, 0))
}

/// Largest free data paragraph count across the MCB chain.
pub fn largest_free<M: McbMem>(mem: &mut M, first_mcb_seg: u16) -> u16 {
    let mut cur = first_mcb_seg;
    let mut largest = 0u16;
    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else {
            break;
        };
        if h.owner == 0 {
            h = coalesce_free_forward(mem, cur, h);
            if h.paras > largest {
                largest = h.paras;
            }
        }
        if h.sig == b'Z' {
            break;
        }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            break;
        };
        cur = next;
    }
    largest
}

/// First paragraph past the contiguous run of allocated blocks from `first_mcb_seg`.
pub fn first_free_after_contiguous<M: McbMem>(mem: &M, first_mcb_seg: u16) -> u16 {
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(h) = read_mcb(mem, cur) else {
            break;
        };
        if h.owner == 0 {
            return cur.min(CONV_MEM_TOP);
        }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else {
            return CONV_MEM_TOP;
        };
        if h.sig == b'Z' {
            return next.min(CONV_MEM_TOP);
        }
        cur = next;
    }
    cur.min(CONV_MEM_TOP)
}

/// Set `owner` on the MCB for `data_seg` if present on the chain.
pub fn set_owner<M: McbMem>(mem: &mut M, first_mcb_seg: u16, data_seg: u16, owner: u16) {
    let Some(target) = data_seg.checked_sub(1) else { return };
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else { break };
        if cur == target {
            h.owner = owner;
            write_mcb(mem, cur, h);
            return;
        }
        if h.sig == b'Z' { break; }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else { break };
        cur = next;
    }
}

/// Free all MCBs owned by `owner` and coalesce adjacent free blocks.
pub fn free_by_owner<M: McbMem>(mem: &mut M, first_mcb_seg: u16, owner: u16) {
    if owner == 0 { return; }
    let mut cur = first_mcb_seg;
    let mut prev_free: Option<(u16, McbHeader)> = None;
    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else { break };
        if h.owner == owner {
            h.owner = 0;
            write_mcb(mem, cur, h);
        }
        if h.owner == 0 {
            h = coalesce_free_forward(mem, cur, h);
            if let Some((p_seg, mut p_h)) = prev_free {
                if let Some(combined) = p_h.paras.checked_add(1).and_then(|p| p.checked_add(h.paras)) {
                    p_h.paras = combined;
                    p_h.sig = h.sig;
                    write_mcb(mem, p_seg, p_h);
                    cur = p_seg;
                    h = p_h;
                }
            }
            prev_free = Some((cur, h));
        } else {
            prev_free = None;
        }
        if h.sig == b'Z' { break; }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else { break };
        cur = next;
    }
}

/// Check whether `data_seg` is an allocated block on the chain.
pub fn contains_block<M: McbMem>(mem: &M, first_mcb_seg: u16, data_seg: u16) -> bool {
    let Some(target) = data_seg.checked_sub(1) else { return false };
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(h) = read_mcb(mem, cur) else { return false };
        if cur == target {
            return h.owner != 0;
        }
        if h.sig == b'Z' { break; }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else { break };
        cur = next;
    }
    false
}

/// Check whether `[child .. top]` lies wholly inside a block owned by `owner` (for `AH=55h`).
pub fn range_owned_by<M: McbMem>(mem: &M, first_mcb_seg: u16, owner: u16, child: u16, top: u16) -> bool {
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(h) = read_mcb(mem, cur) else { return false };
        if h.owner == owner {
            let seg = cur.saturating_add(1);
            let end = u32::from(seg) + u32::from(h.paras);
            if seg <= child && u32::from(child) + 0x10 <= end && u32::from(top) <= end {
                return true;
            }
        }
        if h.sig == b'Z' { break; }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else { break };
        cur = next;
    }
    false
}

/// Reserve a fixed block at `data_seg` of `paras` paragraphs owned by `owner`
/// (carving out of whichever free MCB contains it, or resizing if already present).
pub fn keep_resident<M: McbMem>(mem: &mut M, first_mcb_seg: u16, data_seg: u16, paras: u16, owner: u16) {
    let paras = paras.min(CONV_MEM_TOP.saturating_sub(data_seg));
    if paras == 0 {
        return;
    }
    if contains_block(mem, first_mcb_seg, data_seg) {
        set_owner(mem, first_mcb_seg, data_seg, owner);
        let _ = resize(mem, first_mcb_seg, data_seg, paras);
        return;
    }
    let Some(target_mcb) = data_seg.checked_sub(1) else { return };
    let target_end = u32::from(data_seg) + u32::from(paras);
    let mut cur = first_mcb_seg;
    for _ in 0..MAX_MCB_STEPS {
        let Some(mut h) = read_mcb(mem, cur) else { break };
        if h.owner == 0 {
            h = coalesce_free_forward(mem, cur, h);
            let cur_end = u32::from(cur) + 1 + u32::from(h.paras);
            if target_mcb >= cur && target_end <= cur_end {
                let orig_sig = h.sig;
                if target_mcb > cur {
                    let left_paras = target_mcb - cur - 1;
                    write_mcb(mem, cur, McbHeader { sig: b'M', owner: 0, paras: left_paras });
                }
                if target_end < cur_end {
                    let right_mcb = target_end as u16;
                    let right_paras = (cur_end - target_end - 1) as u16;
                    write_mcb(mem, target_mcb, McbHeader { sig: b'M', owner, paras });
                    write_mcb(mem, right_mcb, McbHeader { sig: orig_sig, owner: 0, paras: right_paras });
                } else {
                    write_mcb(mem, target_mcb, McbHeader { sig: orig_sig, owner, paras });
                }
                return;
            }
        }
        if h.sig == b'Z' { break; }
        let Some(next) = cur.checked_add(1).and_then(|s| s.checked_add(h.paras)) else { break };
        cur = next;
    }
}
