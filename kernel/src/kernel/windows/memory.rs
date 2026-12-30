//! Address reservations and page backing. NT flag/status translation lives in RETROOS.DLL.
use super::{Api, WindowsState};
use alloc::{vec, vec::Vec};

pub(super) struct Region {
    base: u32,
    pages: Vec<Option<u32>>,
    shared: bool,
    mapped: bool,
    image: bool,
}

// Kept below the DLL slots and the legacy Win16 heap, with an overflow arena
// above `HEAP_BASE` (below the initial stack/PEB/TEB region) so large virtual
// reservations (e.g. Quake 2's per-model 2 MiB `Hunk_Begin` arenas) have ~1 GiB
// of virtual space without colliding with DLL images.
const START: u32 = 0x0100_0000;
const END: u32 = 0x1000_0000;
const HIGH_START: u32 = super::HEAP_BASE;
const HIGH_END: u32 = 0x7fc0_0000;

/// Reserved and committed bytes tracked by the Windows address-space manager.
pub(super) fn statistics(state: &WindowsState) -> [u32; 2] {
    let images = state.modules.iter().filter_map(|m| super::pe::Image::parse(&m.data).ok()
        .map(|image| (m.base, image.header.size_image.div_ceil(4096) as usize)));
    let fixed_images = images.clone().filter(|&(base, _)| !state.memory.iter().any(|r|
        base >= r.base && base < r.base + r.pages.len() as u32 * 4096)).map(|(_, pages)| pages).sum::<usize>();
    let fixed = fixed_images + state.protections.iter().filter(|&&(page, _)|
        !state.memory.iter().any(|r| page >= r.base && page < r.base + r.pages.len() as u32 * 4096)
        && !images.clone().any(|(base, pages)| page >= base && page < base + pages as u32 * 4096)).count();
    let reserved = fixed + state.memory.iter().map(|r| r.pages.len()).sum::<usize>();
    let committed = fixed + state.memory.iter().map(|r| r.pages.iter().filter(|p| p.is_some()).count()).sum::<usize>();
    [(reserved * 4096) as u32, (committed * 4096) as u32]
}

#[cfg(test)]
mod statistics_tests {
    use super::*;

    #[test]
    fn initial_stack_queries_keep_the_reservation_base() {
        let mut state = WindowsState::new();
        state.stack_base = 0x7fe0_0000;
        state.stack_size = 0x10_0000;
        for offset in [0, 4096, state.stack_size - 4096] {
            let info = query(&state, state.stack_base + offset + 32).unwrap();
            assert_eq!(info[1], state.stack_base);
            assert_eq!(info[0] + info[3], state.stack_base + state.stack_size);
            assert_eq!(info[4..], [0x1000, 4, 0x20000]);
        }
    }

    #[test]
    fn reservations_are_not_resident_and_protected_pages_are_not_counted_twice() {
        let mut state = WindowsState::new();
        state.memory.push(Region { base: START, pages: vec![Some(1), None, None],
            shared: false, mapped: false, image: false });
        state.protections.extend([(START, 4), (0x7000_0000, 4)]);
        assert_eq!(statistics(&state), [4 * 4096, 2 * 4096]);
        state.memory[0].pages[1] = Some(1);
        assert_eq!(statistics(&state), [4 * 4096, 3 * 4096]);
    }
}

pub(super) fn call<A: crate::Core>(
    machine: &mut A,
    state: &mut WindowsState,
    api: Api,
    base: u32,
    size: u32,
    flags: u32,
) -> u32 {
    if api == Api::MemoryReserve {
        if size == 0 || size & 4095 != 0 || base & 65535 != 0 {
            return 0;
        }
        let start = START;
        let mut candidate = if base == 0 { start } else { base };
        loop {
            let Some(end) = candidate.checked_add(size) else {
                return 0;
            };
            let in_low = candidate >= start && end <= END;
            let in_high = candidate >= HIGH_START
                && end <= if base != 0 { 0x7ff0_0000 } else { HIGH_END };
            if !in_low && !in_high {
                if base == 0 && candidate < HIGH_START {
                    candidate = HIGH_START;
                    continue;
                }
                return 0;
            }
            let regions = state
                .memory
                .iter()
                .map(|r| (r.base, r.base + r.pages.len() as u32 * 4096));
            let images = state.modules.iter().filter_map(|m| {
                let image = super::pe::Image::parse(&m.data).ok()?;
                Some((m.base, m.base.checked_add(image.header.size_image)?))
            });
            let overlap = regions
                .chain(images)
                .find(|&(lo, hi)| candidate < hi && end > lo);
            if let Some((_, hi)) = overlap {
                if base != 0 {
                    return 0;
                }
                let Some(next) = hi.checked_add(65535) else {
                    return 0;
                };
                candidate = next & !65535;
                continue;
            }
            state.memory.push(Region {
                base: candidate,
                shared: false,
                mapped: false,
                image: false,
                pages: vec![None; (size / 4096) as usize],
            });
            return candidate;
        }
    }
    if api == Api::MemoryRelease {
        let Some(index) = state.memory.iter().position(|r| r.base == base) else {
            return 0;
        };
        if (state.memory[index].shared || state.memory[index].mapped) && flags != 1 {
            return 0;
        }
        let region = state.memory.remove(index);
        let end = base + region.pages.len() as u32 * 4096;
        state
            .protections
            .retain(|&(page, _)| page < base || page >= end);
        for (i, backed) in region.pages.into_iter().enumerate() {
            if backed.is_some() {
                crate::kernel::memory::reset(machine, base as usize / 4096 + i, 1);
            }
        }
        return 1;
    }
    if size == 0 || (base | size) & 4095 != 0 || flags & !3 != 0 {
        return 0;
    }
    let Some(end) = base.checked_add(size) else {
        return 0;
    };
    let Some(region) = state
        .memory
        .iter_mut()
        .find(|r| base >= r.base && end <= r.base + r.pages.len() as u32 * 4096)
    else {
        return 0;
    };
    if region.shared || region.mapped {
        return 0;
    }
    if api == Api::MemoryDecommit {
        state
            .protections
            .retain(|&(page, _)| page < base || page >= end);
    }
    let first = ((base - region.base) / 4096) as usize;
    for i in first..first + (size / 4096) as usize {
        let address = region.base as usize + i * 4096;
        if api == Api::MemoryCommit {
            // Recommitting a page must preserve its contents and protection.
            if region.pages[i].is_none() {
                crate::kernel::memory::reset(machine, address / 4096, 1);
                crate::kernel::memory::protect(machine, address / 4096, 1, flags & 1 != 0, flags & 2 != 0);
                region.pages[i] = Some(flags);
            }
        } else if region.pages[i].is_some() {
            crate::kernel::memory::reset(machine, address / 4096, 1);
            region.pages[i] = None;
        }
    }
    1
}

pub(super) fn permissions(state: &WindowsState, address: u32) -> Option<u32> {
    let region = state
        .memory
        .iter()
        .find(|r| address >= r.base && address < r.base + r.pages.len() as u32 * 4096)?;
    region.pages[((address - region.base) / 4096) as usize]
}

/// Record the protection of a reservation filled with kernel-owned aliases.
pub(super) fn adopt_shared(state: &mut WindowsState, base: u32, flags: u32) {
    let region = state
        .memory
        .iter_mut()
        .find(|r| r.base == base)
        .expect("shared view reservation");
    region.shared = true;
    region.mapped = true;
    region.pages.fill(Some(flags));
}

pub(super) fn can_protect(state: &WindowsState, address: u32, write: bool, execute: bool) -> bool {
    !state.memory.iter().any(|r| {
        r.shared
            && address >= r.base
            && address < r.base + r.pages.len() as u32 * 4096
            && (execute || write && r.pages[((address-r.base)/4096) as usize]
                .is_none_or(|flags| flags & 1 == 0))
    })
}

pub(super) fn mark_mapped(state: &mut WindowsState, base: u32) {
    if let Some(region) = state.memory.iter_mut().find(|r| r.base == base) {
        region.mapped = true;
    }
}

/// Describe a contiguous run of pages with the same state/protection.
pub(super) fn query(state: &WindowsState, address: u32) -> Option<[u32; 7]> {
    if address >= super::USER_LIMIT {
        return None;
    }
    let base = address & !4095;
    if let Some(region) = state
        .memory
        .iter()
        .find(|r| base >= r.base && base < r.base + r.pages.len() as u32 * 4096)
    {
        let first = ((base - region.base) / 4096) as usize;
        let protection = super::memory_protection(state, base).unwrap_or(0);
        let committed = region.pages[first].is_some();
        let mut end = first + 1;
        while end < region.pages.len()
            && region.pages[end].is_some() == committed
            && super::memory_protection(state, region.base + end as u32 * 4096).unwrap_or(0)
                == protection
        {
            end += 1;
        }
        return Some([
            base,
            region.base,
            super::memory_protection(state, region.base).unwrap_or(1),
            (end - first) as u32 * 4096,
            if committed { 0x1000 } else { 0x2000 },
            protection,
            if region.image {
                0x1000000
            } else if region.mapped {
                0x40000
            } else {
                0x20000
            },
        ]);
    }
    if let Some(protection) = super::memory_protection(state, base) {
        // Static images and process/thread structures are committed too.
        let image = state.modules.iter().find_map(|m| {
            let size = super::pe::Image::parse(&m.data).ok()?.header.size_image;
            (base >= m.base && base < m.base + size)
                .then_some((m.base, (m.base + size + 4095) & !4095))
        });
        let stack = (base >= state.stack_base && base < state.stack_base + state.stack_size)
            .then_some((state.stack_base, state.stack_base + state.stack_size));
        let (allocation, limit) = image.or(stack).unwrap_or((base, base + 4096));
        let mut end = base + 4096;
        while end < limit && super::memory_protection(state, end) == Some(protection) {
            end += 4096;
        }
        return Some([
            base,
            allocation,
            protection,
            end - base,
            0x1000,
            protection,
            if image.is_some() { 0x1000000 } else { 0x20000 },
        ]);
    }
    // Find the next reserved range without reading or allocating guest memory.
    let mut end = super::USER_LIMIT;
    for region in &state.memory {
        if region.base > base {
            end = end.min(region.base);
        }
    }
    for module in &state.modules {
        if module.base > base {
            end = end.min(module.base);
        }
    }
    for fixed in [
        state.stack_base,
        super::PROCESS_DATA,
        super::TEB_BASE,
        super::PEB_BASE,
    ] {
        if fixed > base {
            end = end.min(fixed);
        }
    }
    Some([base, 0, 0, end - base, 0x10000, 1, 0])
}

pub(super) fn mark_image(state: &mut WindowsState, base: u32) {
    if let Some(region) = state.memory.iter_mut().find(|r| r.base == base) {
        region.mapped = true;
        region.image = true;
    }
}
