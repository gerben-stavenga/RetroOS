//! Read-only file sections. The DLL supplies NT policy; views own their pages.
use super::*;
use crate::kernel::vfs;
use alloc::sync::Arc;
struct Section {
    data: Vec<u8>,
    image: bool,
    identity: u64,
}
#[derive(Default)]
pub(super) struct State {
    handles: Vec<Option<Arc<Section>>>,
    views: Vec<(u32, u32, Arc<Section>)>,
}
pub(super) fn call<A: crate::Core>(
    machine: &mut A,
    kt: &mut thread::KernelThread<A>,
    state: &mut WindowsState,
    args: [u32; 6],
) -> u32 {
    let [op, handle, offset, size, flags, _] = args;
    if op == 5 {
        let Some(first) = memory::query(state, handle).filter(|m|m[4] != 0x10000) else {return 0xc0000141;};
        let Some(second) = memory::query(state, offset).filter(|m|m[4] != 0x10000) else {return 0xc0000141;};
        if first[6] == 0x20000 || second[6] == 0x20000 {return 0xc0000018;}
        if first[1] == second[1] {return 0;}
        let identity = |address| {
            state.sections.views.iter().find(|(base,size,_)|address >= *base && address - *base < *size)
                .map(|(_,_,section)|section.identity)
                .or_else(||state.modules.iter().find(|m|m.contains(address))
                    .and_then(|m|vfs::stat(&m.path,true).map(|s|s.ino)))
        };
        return if identity(handle).filter(|&id|id != 0).is_some_and(|id|Some(id) == identity(offset)) {0}else{0xc00000d4};
    }
    if op == 0 {
        let Some(thread::FdKind::Vfs(file)) = kt.fds.get(handle as usize).copied() else {
            return 0xc0000008;
        };
        let length = vfs::file_size_by_handle(file);
        if length == 0 {
            return 0xc000011e;
        }
        if size != 0 && size > length {
            return 0xc0000040;
        }
        let length = if size == 0 { length } else { size };
        let saved = vfs::seek_by_handle(file, 0, 1);
        if saved < 0 || vfs::seek_by_handle(file, 0, 0) < 0 {
            return 0xc0000001;
        }
        let mut data = Vec::new();
        if data.try_reserve_exact(length as usize).is_err() {
            vfs::seek_by_handle(file, saved, 0);
            return 0xc0000017;
        }
        data.resize(length as usize, 0);
        let mut read = 0;
        while read < data.len() {
            let n = vfs::read_by_handle(file, &mut data[read..]);
            if n <= 0 {
                break;
            }
            read += n as usize;
        }
        vfs::seek_by_handle(file, saved, 0);
        if read != data.len() {
            return 0xc0000011;
        }
        let slot = state
            .sections
            .handles
            .iter()
            .position(Option::is_none)
            .unwrap_or(state.sections.handles.len());
        if slot == state.sections.handles.len() {
            state.sections.handles.push(None);
        }
        let image = flags & 0x1000000 != 0;
        if image {
            let Ok(parsed) = pe::Image::parse(&data) else {
                return 0xc000007b;
            };
            if parsed.header.section_alignment < 4096 {
                return 0xc00000bb;
            }
            if parsed.header.size_headers > parsed.header.size_image
                || parsed.header.size_headers as usize > data.len()
            {
                return 0xc000007b;
            }
            let Ok(sections) = parsed.sections() else {
                return 0xc000007b;
            };
            for section in sections {
                if section
                    .rva
                    .checked_add(section.virtual_size.max(section.raw_size))
                    .is_none_or(|end| end > parsed.header.size_image)
                    || (section.raw_offset != 0
                        && section
                            .raw_offset
                            .checked_add(section.raw_size)
                            .is_none_or(|end| end as usize > data.len()))
                {
                    return 0xc000007b;
                }
            }
        }
        state.sections.handles[slot] = Some(Arc::new(Section { data, image, identity:vfs::file_ino_by_handle(file) }));
        ipc_write_u32(crate::kernel::memory::ipc(machine), 0, 0x76000000 | (slot as u32 * 4));
        return 0;
    }
    if op == 3 {
        let Some(index) = state.sections.views.iter().position(|&(base,_,_)| base == handle) else {
            return 0xc0000019;
        };
        memory::call(machine, state, Api::MemoryRelease, handle, 0, 1);
        state.sections.views.swap_remove(index);
        return 0;
    }
    let Some(index) = handle
        .checked_sub(0x76000000)
        .filter(|h| h % 4 == 0)
        .map(|h| h as usize / 4)
        .filter(|&i| state.sections.handles.get(i).is_some_and(Option::is_some))
    else {
        return 0xc0000008;
    };
    if op == 2 {
        state.sections.handles[index] = None;
        return 0;
    }
    let section = state.sections.handles[index].as_ref().unwrap().clone();
    if op == 4 {
        if !section.image {
            return 0xc0000049;
        }
        let image = pe::Image::parse(&section.data).unwrap();
        let opt = image.header.at + 24;
        let word = |at| u16::from_le_bytes(section.data[at..at + 2].try_into().unwrap()) as u32;
        let long = |at| u32::from_le_bytes(section.data[at..at + 4].try_into().unwrap());
        let info = [
            image.header.image_base.wrapping_add(image.header.entry_rva),
            0,
            image.header.stack_reserve,
            long(opt + 76),
            image.header.subsystem as u32,
            word(opt + 50) | (word(opt + 48) << 16),
            word(opt + 40) | (word(opt + 42) << 16),
            image.header.characteristics as u32 | (word(opt + 70) << 16),
            0x14c | ((long(opt + 4) != 0) as u32) << 16,
            0,
            section.data.len() as u32,
            long(opt + 64),
        ];
        let ipc = crate::kernel::memory::ipc(machine);
        for (i, value) in info.into_iter().enumerate() {
            ipc_write_u32(ipc, i * 4, value);
        }
        return 0;
    }
    if section.image {
        if op != 1 || offset != 0 {
            return 0xc000000d;
        }
        let image = pe::Image::parse(&section.data).unwrap();
        let Some(length) = image.header.size_image.checked_add(4095).map(|n| n & !4095) else {
            return 0xc000007b;
        };
        if size != 0 && size < length {
            return 0xc000001f;
        }
        let requested = ipc_read_u32(crate::kernel::memory::ipc(machine), 0);
        let mut base = memory::call(
            machine,
            state,
            Api::MemoryReserve,
            if requested == 0 {
                image.header.image_base
            } else {
                requested
            },
            length,
            0,
        );
        if base == 0 && requested == 0 {
            base = memory::call(machine, state, Api::MemoryReserve, 0, length, 0);
        }
        if base == 0 {
            return 0xc0000018;
        }
        if memory::call(machine, state, Api::MemoryCommit, base, length, 1) == 0 {
            memory::call(machine, state, Api::MemoryRelease, base, 0, 0);
            return 0xc0000017;
        }
        let mut img = alloc::vec![0u8; length as usize];
        let hdr_len = image.header.size_headers as usize;
        img[..hdr_len].copy_from_slice(&section.data[..hdr_len]);
        for part in image.sections().unwrap() {
            if part.raw_offset == 0 {
                continue;
            }
            let dst = part.rva as usize;
            let src = part.raw_offset as usize;
            let len = if part.virtual_size != 0 {
                (part.raw_size as usize).min(part.virtual_size as usize)
            } else {
                part.raw_size as usize
            };
            let copy_len = len.min(section.data.len().saturating_sub(src));
            img[dst..dst + copy_len].copy_from_slice(&section.data[src..src + copy_len]);
        }
        crate::kernel::memory::install_private_bytes(
            machine,
            base as usize / 4096,
            length as usize / 4096,
            &img,
            false,
            false,
        );
        let _ = super::change_protection(machine, state, base, length, 2);
        for part in image.sections().unwrap() {
            let count = part.virtual_size.max(part.raw_size);
            if count == 0 {
                continue;
            }
            let access = match (
                part.characteristics & 0x80000000 != 0,
                part.characteristics & 0x20000000 != 0,
            ) {
                (false, false) => 2,
                (true, false) => 4,
                (false, true) => 0x20,
                (true, true) => 0x40,
            };
            let _ = super::change_protection(machine, state, base + part.rva, count, access);
        }
        memory::mark_image(state, base);
        state.sections.views.push((base,length,section.clone()));
        let ipc = crate::kernel::memory::ipc(machine);
        ipc_write_u32(ipc, 0, base);
        ipc_write_u32(ipc, 4, length);
        return if base == image.header.image_base {
            0
        } else {
            0x40000003
        };
    }
    if op != 1 || offset & 65535 != 0 || !matches!(flags, 2 | 8) {
        return 0xc000000d;
    }
    let data = &section.data;
    if offset as usize >= data.len() {
        return 0xc0000020;
    }
    let available = (data.len() as u32 - offset + 4095) & !4095;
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
    if memory::call(machine, state, Api::MemoryCommit, base, length, 1) == 0 {
        memory::call(machine, state, Api::MemoryRelease, base, 0, 0);
        return 0xc0000017;
    }
    let count = (length as usize).min(data.len() - offset as usize);
    crate::kernel::memory::install_private_bytes(
        machine,
        base as usize / 4096,
        length as usize / 4096,
        &data[offset as usize..offset as usize + count],
        flags == 8,
        false,
    );
    let _ = super::change_protection(machine, state, base, length, if flags == 8 { 4 } else { 2 });
    memory::mark_mapped(state, base);
    state.sections.views.push((base,length,section.clone()));
    let ipc = crate::kernel::memory::ipc(machine);
    ipc_write_u32(ipc, 0, base);
    ipc_write_u32(ipc, 4, length);
    0
}
