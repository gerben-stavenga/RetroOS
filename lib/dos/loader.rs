//! Ring-3 DOS `.COM` and MZ `.EXE` program loader + boot-time MCB/PSP/env setup.
//!
//! Runs in flat 32-bit Ring 3 (`USER_CS` / `USER_DS`) at `dos_boot_entry`
//! before handing off to VM86 via `rm_boot_enter_16`.

use dos_abi::{
    DLL_DRIVE_COUNT, DLL_DRIVE_FLAG_VALID, DLL_DRIVE_PREFIX_STRIDE, DOS_BOOT_IMAGE_BASE,
    DOS_BOOT_META_BASE, DOS_ENV_PARAS, LOWMEM_ALLOC_MEDIA_ADDR, LOWMEM_BOOT_PSP_ADDR,
    LOWMEM_BOOT_PSP_SEG, LOWMEM_CDROM_HDR_ADDR, LOWMEM_CDROM_RETF_ADDR, LOWMEM_CDS_ADDR,
    LOWMEM_DDPT_ADDR, LOWMEM_DOS_DATA_BASE, LOWMEM_DOS_DATA_SIZE, LOWMEM_FIRST_MCB_ADDR,
    LOWMEM_INDOS_FLAG_ADDR, LOWMEM_LOL_ADDR, LOWMEM_SFT_ADDR, LOWMEM_VM86_SP_ADDR,
    LOWMEM_VM86_STACK_TOP, ROM_BIOS_INT09_OFF,
    ROM_BIOS_INT11_OFF, ROM_BIOS_INT12_OFF, ROM_BIOS_INT16_OFF, ROM_BIOS_INT1A_OFF,
    ROM_BIOS_INT33_OFF, ROM_IRET_OFF, ROM_SEG, ROM_VEC_OFF, ROM_VM86_EOI_MASTER_OFF,
    ROM_VM86_EOI_SLAVE_OFF, ROM_VM86_INT08_OFF, ROM_VM86_INT10_OFF, ROM_VM86_INT13_OFF,
    ROM_VM86_INT14_OFF, ROM_VM86_INT15_OFF, ROM_VM86_INT21_OFF, ROM_VM86_INT25_26_OFF,
    ROM_VM86_INT29_OFF, ROM_VM86_INT2F_OFF, ROM_VM86_INT67_OFF, ROM_VM86_INT7A_OFF,
};

use crate::irq::dos_data;
use crate::{
    FlatMcbMem, SYS_EXIT, SYS_MUNMAP, flat_read_u8, flat_read_u16, flat_read_u32, flat_write_u8,
    flat_write_u16, flat_write_u32, os_syscall3,
};

/// Initialize the DOS internal tables in `LowMem` (`0x0D80..0x1760`):
/// bootstrap sentinel PSP, List of Lists (LOL), System File Table (SFT),
/// Current Directory Structure (CDS), and MSCDEX CD-ROM device header.
fn init_dos_lowmem(heap_start: u16) {
    unsafe {
        core::ptr::write_bytes(LOWMEM_DOS_DATA_BASE as *mut u8, 0, LOWMEM_DOS_DATA_SIZE);

        // Bootstrap sentinel PSP (self-referencing parent_psp terminates walks).
        flat_write_u8(LOWMEM_BOOT_PSP_ADDR + 0x00, 0xCD);
        flat_write_u8(LOWMEM_BOOT_PSP_ADDR + 0x01, 0x20);
        flat_write_u16(LOWMEM_BOOT_PSP_ADDR + 0x02, 0xA000);
        flat_write_u16(LOWMEM_BOOT_PSP_ADDR + 0x16, LOWMEM_BOOT_PSP_SEG);

        // [LOL - 2] = first MCB segment.
        flat_write_u16(LOWMEM_FIRST_MCB_ADDR, heap_start);
        // Private SS=0 VM86-bridge stack pointer (`rm_to_dll_16` / `rm_from_dll_16`).
        flat_write_u16(LOWMEM_VM86_SP_ADDR, LOWMEM_VM86_STACK_TOP as u16);

        // List of Lists (64 bytes at LOWMEM_LOL_ADDR).
        let d = dos_data();
        let last_drive = d.last_drive.max(4);
        flat_write_u16(LOWMEM_LOL_ADDR + 0x04, (LOWMEM_SFT_ADDR & 0xF) as u16);
        flat_write_u16(LOWMEM_LOL_ADDR + 0x06, (LOWMEM_SFT_ADDR >> 4) as u16);
        flat_write_u16(LOWMEM_LOL_ADDR + 0x16, (LOWMEM_CDS_ADDR & 0xF) as u16);
        flat_write_u16(LOWMEM_LOL_ADDR + 0x18, (LOWMEM_CDS_ADDR >> 4) as u16);
        flat_write_u8(LOWMEM_LOL_ADDR + 0x20, 2); // block_devs
        flat_write_u8(LOWMEM_LOL_ADDR + 0x21, last_drive);

        // SFT header + stdin/stdout/stderr character devices (20 entries x 59 B).
        flat_write_u32(LOWMEM_SFT_ADDR, 0xFFFF_FFFF);
        flat_write_u16(LOWMEM_SFT_ADDR + 4, 20);
        for fd in 0..3u32 {
            let entry = LOWMEM_SFT_ADDR + 6 + fd * 59;
            flat_write_u16(entry, 1); // refcount
            flat_write_u16(entry + 5, if fd == 0 { 0x81 } else { 0x82 }); // device_info
        }

        // CDS array (12 drives x 81 bytes), matching published drive prefixes.
        for i in 0..DLL_DRIVE_COUNT {
            let flags = d.drive_prefixes[i * (DLL_DRIVE_PREFIX_STRIDE as usize) + 1];
            if i < 4 || (flags & DLL_DRIVE_FLAG_VALID) != 0 {
                let cds = LOWMEM_CDS_ADDR + (i as u32) * 81;
                flat_write_u8(cds, b'A' + i as u8);
                flat_write_u8(cds + 1, b':');
                flat_write_u8(cds + 2, b'\\');
                flat_write_u16(cds + 0x43, 0x4000); // physical drive valid
                flat_write_u16(cds + 0x4F, 2); // backslash_off
            }
        }

        // MSCDEX CD-ROM device header (22 bytes) + shared RETF stub.
        let hdr_seg_base = LOWMEM_CDROM_HDR_ADDR & !0xF;
        let retf_off = (LOWMEM_CDROM_RETF_ADDR - hdr_seg_base) as u16;
        flat_write_u32(LOWMEM_CDROM_HDR_ADDR + 0, u32::MAX);
        flat_write_u16(LOWMEM_CDROM_HDR_ADDR + 4, 0xC800);
        flat_write_u16(LOWMEM_CDROM_HDR_ADDR + 6, retf_off);
        flat_write_u16(LOWMEM_CDROM_HDR_ADDR + 8, retf_off);
        let name = b"MSCD001 ";
        for i in 0..8usize {
            flat_write_u8(LOWMEM_CDROM_HDR_ADDR + 10 + i as u32, name[i]);
        }
        flat_write_u16(LOWMEM_CDROM_HDR_ADDR + 18, 0);
        flat_write_u8(LOWMEM_CDROM_HDR_ADDR + 20, 4); // D: == 4
        flat_write_u8(LOWMEM_CDROM_HDR_ADDR + 21, 1); // subunits
        flat_write_u8(LOWMEM_CDROM_RETF_ADDR, 0xCB); // RETF

        // Publish LowMem pointers into DosDllData.
        d.cdrom_header = LOWMEM_CDROM_HDR_ADDR;
        d.indos_flag = LOWMEM_INDOS_FLAG_ADDR;
        d.lol = LOWMEM_LOL_ADDR;
        d.alloc_media = LOWMEM_ALLOC_MEDIA_ADDR;

        // Wire pure guest-local VM86 ROM handlers and VM86 -> 32-bit DOS.DLL bridges.
        for &(int_num, off) in &[
            (0x08u8, ROM_VM86_INT08_OFF),
            (0x09u8, ROM_BIOS_INT09_OFF),
            (0x0Au8, ROM_VM86_EOI_MASTER_OFF),
            (0x0Bu8, ROM_VM86_EOI_MASTER_OFF),
            (0x0Cu8, ROM_VM86_EOI_MASTER_OFF),
            (0x0Du8, ROM_VM86_EOI_MASTER_OFF),
            (0x0Eu8, ROM_VM86_EOI_MASTER_OFF),
            (0x0Fu8, ROM_VM86_EOI_MASTER_OFF),
            (0x10u8, ROM_VM86_INT10_OFF),
            (0x11u8, ROM_BIOS_INT11_OFF),
            (0x12u8, ROM_BIOS_INT12_OFF),
            (0x13u8, ROM_VM86_INT13_OFF),
            (0x14u8, ROM_VM86_INT14_OFF),
            (0x15u8, ROM_VM86_INT15_OFF),
            (0x16u8, ROM_BIOS_INT16_OFF),
            (0x1Au8, ROM_BIOS_INT1A_OFF),
            (0x1Cu8, ROM_IRET_OFF),
            (0x21u8, ROM_VM86_INT21_OFF),
            (0x25u8, ROM_VM86_INT25_26_OFF),
            (0x26u8, ROM_VM86_INT25_26_OFF),
            (0x28u8, ROM_IRET_OFF),
            (0x29u8, ROM_VM86_INT29_OFF),
            (0x2Fu8, ROM_VM86_INT2F_OFF),
            (0x33u8, ROM_BIOS_INT33_OFF),
            (0x4Bu8, ROM_IRET_OFF),
            (0x67u8, ROM_VM86_INT67_OFF),
            (0x70u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x71u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x72u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x73u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x74u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x75u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x76u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x77u8, ROM_VM86_EOI_SLAVE_OFF),
            (0x7Au8, ROM_VM86_INT7A_OFF),
        ] {
            flat_write_u16(u32::from(int_num) * 4, off);
            flat_write_u16(u32::from(int_num) * 4 + 2, ROM_SEG);
        }

        // Kernel-owned process-control soft INTs (`0xF000:FE70 + int_num`).
        for &int_num in &[0x20u8, 0x2E] {
            flat_write_u16(u32::from(int_num) * 4, ROM_VEC_OFF + u16::from(int_num));
            flat_write_u16(u32::from(int_num) * 4 + 2, ROM_SEG);
        }

        // Diskette parameter table (1.44M defaults) pointed at by IVT 1Eh.
        let ddpt: [u8; 11] = [0xAF, 0x02, 0x25, 0x02, 18, 0x1B, 0xFF, 0x6C, 0xF6, 0x0F, 0x08];
        for (i, &b) in ddpt.iter().enumerate() {
            flat_write_u8(LOWMEM_DDPT_ADDR + i as u32, b);
        }
        flat_write_u16(0x1E * 4, (LOWMEM_DDPT_ADDR & 0xF) as u16);
        flat_write_u16(0x1E * 4 + 2, (LOWMEM_DDPT_ADDR >> 4) as u16);

        // Force NumLock OFF in BIOS keyboard-flags byte (40:17 bit 5).
        let kbd_flags = flat_read_u8(0x417) & !0x20;
        flat_write_u8(0x417, kbd_flags);
    }
}

const COM_OFFSET: u16 = 0x0100;
const COM_SP: u16 = 0xFFFE;

#[inline]
fn fill_env(env_base: u32, parent_env: &[u8], prog_name: &[u8]) {
    let cap = (DOS_ENV_PARAS as usize) * 16;
    for i in 0..cap {
        unsafe { flat_write_u8(env_base + i as u32, 0) };
    }
    let suffix_need = 2 + prog_name.len() + 1;
    let vars_cap = cap.saturating_sub(suffix_need);
    let mut off = 0usize;
    let mut i = 0usize;
    let mut prev_was_nul = false;
    let mut terminated = false;
    while off < vars_cap && i < parent_env.len() {
        let b = parent_env[i];
        unsafe { flat_write_u8(env_base + off as u32, b) };
        i += 1;
        off += 1;
        if b == 0 && prev_was_nul {
            terminated = true;
            break;
        }
        prev_was_nul = b == 0;
    }
    if !terminated {
        let pad = if off == 0 || !prev_was_nul { 2 } else { 1 };
        off = (off + pad).min(vars_cap);
    }
    // DOS 3+ suffix: word 01 00 + uppercase drive-qualified program pathname + NUL.
    if off + 2 <= cap {
        unsafe {
            flat_write_u8(env_base + off as u32, 0x01);
            flat_write_u8(env_base + off as u32 + 1, 0x00);
        }
        off += 2;
    }
    for &b in prog_name {
        if off + 1 >= cap {
            break;
        }
        unsafe { flat_write_u8(env_base + off as u32, b) };
        off += 1;
    }
    if off < cap {
        unsafe { flat_write_u8(env_base + off as u32, 0) };
    }
}

#[inline]
fn init_psp(psp_seg: u16, env_seg: u16, parent_psp: u16, cmdtail: &[u8]) {
    let base = (psp_seg as u32) << 4;
    for i in 0..256u32 {
        unsafe { flat_write_u8(base + i, 0) };
    }
    unsafe {
        flat_write_u8(base + 0x00, 0xCD);
        flat_write_u8(base + 0x01, 0x20);
        flat_write_u16(base + 0x02, 0xA000); // top_of_mem
        flat_write_u16(base + 0x16, parent_psp);
        // JFT: 0/1/2 = stdin/stdout/stderr, 3..20 = 0xFF (unused)
        flat_write_u8(base + 0x18, 0);
        flat_write_u8(base + 0x19, 1);
        flat_write_u8(base + 0x1A, 2);
        for i in 3..20u32 {
            flat_write_u8(base + 0x18 + i, 0xFF);
        }
        flat_write_u16(base + 0x2C, env_seg);
        flat_write_u16(base + 0x32, 20); // max_files
        flat_write_u16(base + 0x34, 0x0018); // jft_far_off
        flat_write_u16(base + 0x36, psp_seg); // jft_far_seg
        // DN and some DOS launchers include the terminating CR in the
        // supplied length. The PSP length counts only the arguments, not CR.
        let len = cmdtail.iter().position(|&b| b == 0x0D).unwrap_or(cmdtail.len()).min(126);
        flat_write_u8(base + 0x80, len as u8);
        for i in 0..len {
            flat_write_u8(base + 0x81 + i as u32, cmdtail[i]);
        }
        flat_write_u8(base + 0x81 + len as u32, 0x0D);
    }
}

fn set_program_owners(env_seg: u16, psp_seg: u16) {
    let env_mcb = ((env_seg.wrapping_sub(1)) as u32) << 4;
    let psp_mcb = ((psp_seg.wrapping_sub(1)) as u32) << 4;
    unsafe {
        flat_write_u16(env_mcb + 1, psp_seg);
        flat_write_u16(psp_mcb + 1, psp_seg);
    }
}

fn load_com(
    first_mcb: u16,
    parent_psp: u16,
    image_base: u32,
    image_len: u32,
    parent_env: &[u8],
    prog_name: &[u8],
    cmdtail: &[u8],
) -> Option<[u32; 5]> {
    let mut mem = FlatMcbMem;
    let env_seg = dos_abi::mcb::alloc(&mut mem, first_mcb, parent_psp, DOS_ENV_PARAS, 0).ok()?;
    // Real MS-DOS gives a .COM program the entire largest free conventional-memory
    // block (not just 64 KiB); loaders like lemvga.com copy themselves above +64 KiB
    // before shrinking their PSP block with AH=4Ah.
    let com_paras = image_len.min(0xFF00).div_ceil(16) as u16;
    let min_paras = 0x10u16.saturating_add(com_paras).max(0x20);
    let avail = dos_abi::mcb::largest_free(&mut mem, first_mcb);
    let Ok(psp_seg) = (avail >= min_paras)
        .then(|| dos_abi::mcb::alloc(&mut mem, first_mcb, parent_psp, avail, 0))
        .unwrap_or(Err(avail))
    else {
        let _ = dos_abi::mcb::free(&mut mem, first_mcb, env_seg);
        return None;
    };
    let com_sp: u16 = if avail >= 0x1000 { COM_SP } else { (avail << 4).saturating_sub(2) };
    fill_env((env_seg as u32) << 4, parent_env, prog_name);
    init_psp(psp_seg, env_seg, parent_psp, cmdtail);
    set_program_owners(env_seg, psp_seg);

    let load_addr = ((psp_seg as u32) << 4) + COM_OFFSET as u32;
    let copy_len = (image_len as usize).min(0xFF00);
    unsafe {
        core::ptr::copy_nonoverlapping(image_base as *const u8, load_addr as *mut u8, copy_len);
    }
    Some([
        psp_seg as u32,
        psp_seg as u32,
        com_sp as u32,
        psp_seg as u32,
        COM_OFFSET as u32,
    ])
}

fn load_exe(
    first_mcb: u16,
    parent_psp: u16,
    image_base: u32,
    image_len: u32,
    parent_env: &[u8],
    prog_name: &[u8],
    cmdtail: &[u8],
) -> Option<[u32; 5]> {
    if image_len < 28 {
        return None;
    }
    let w = |off: u32| unsafe { flat_read_u16(image_base + off) };
    let last_page_bytes = w(0x02) as u32;
    let total_pages = w(0x04) as u32;
    let reloc_count = w(0x06) as u32;
    let header_paragraphs = w(0x08) as u32;
    let min_extra = w(0x0A);
    let max_extra = w(0x0C);
    let init_ss = w(0x0E);
    let init_sp = w(0x10);
    let init_ip = w(0x14);
    let init_cs = w(0x16);
    let reloc_offset = w(0x18) as u32;

    let file_size = if last_page_bytes == 0 {
        total_pages.saturating_mul(512)
    } else {
        total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page_bytes)
    };
    let header_size = header_paragraphs.saturating_mul(16);
    let load_size = file_size.saturating_sub(header_size);
    let reloc_end = reloc_offset.saturating_add(reloc_count.saturating_mul(4));
    if header_size > image_len || load_size > image_len - header_size || reloc_end > image_len {
        return None;
    }

    let mut mem = FlatMcbMem;
    let env_seg = dos_abi::mcb::alloc(&mut mem, first_mcb, parent_psp, DOS_ENV_PARAS, 0).ok()?;
    let avail = match dos_abi::mcb::alloc(&mut mem, first_mcb, parent_psp, 0xFFFF, 0) {
        Ok(_) => 0xFFFF,
        Err(max) => max,
    };
    let load_paras = load_size.div_ceil(16) as u16;
    let base_paras = 0x10u16.saturating_add(load_paras);
    let floor = base_paras.saturating_add(min_extra);
    if avail < floor {
        let _ = dos_abi::mcb::free(&mut mem, first_mcb, env_seg);
        return None;
    }
    let prog_paras = base_paras.saturating_add(max_extra).min(avail).max(floor);
    let Ok(psp_seg) = dos_abi::mcb::alloc(&mut mem, first_mcb, parent_psp, prog_paras, 0) else {
        let _ = dos_abi::mcb::free(&mut mem, first_mcb, env_seg);
        return None;
    };
    let end_seg = psp_seg.wrapping_add(prog_paras);
    fill_env((env_seg as u32) << 4, parent_env, prog_name);
    init_psp(psp_seg, env_seg, parent_psp, cmdtail);
    set_program_owners(env_seg, psp_seg);

    let load_segment = psp_seg + 0x10;
    let load_base = (load_segment as u32) << 4;
    unsafe {
        core::ptr::copy_nonoverlapping(
            (image_base + header_size) as *const u8,
            load_base as *mut u8,
            load_size as usize,
        );
    }
    let bss_start = load_base + load_size;
    let bss_end = (end_seg as u32) << 4;
    if bss_end > bss_start {
        unsafe { core::ptr::write_bytes(bss_start as *mut u8, 0, (bss_end - bss_start) as usize) };
    }

    for i in 0..reloc_count {
        let entry = reloc_offset + i * 4;
        let off = w(entry) as u32;
        let seg = w(entry + 2) as u32;
        let addr = load_base.wrapping_add((seg << 4) + off);
        let val = unsafe { flat_read_u16(addr) };
        unsafe { flat_write_u16(addr, val.wrapping_add(load_segment)) };
    }

    Some([
        psp_seg as u32,
        init_ss.wrapping_add(load_segment) as u32,
        init_sp as u32,
        init_cs.wrapping_add(load_segment) as u32,
        init_ip as u32,
    ])
}

/// Entry point called by `dos_boot_entry_32`: reads `DosBootMeta` at
/// `DOS_BOOT_META_BASE`, initializes the MCB chain, loads the `.COM` or MZ
/// `.EXE` from `DOS_BOOT_IMAGE_BASE`, unmaps the temporary boot pages, and
/// returns `[psp_seg, ss, sp, cs, ip]` in `out`.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn boot_load(out: &mut [u32; 5]) {
    let meta = DOS_BOOT_META_BASE;
    let image_len = unsafe { flat_read_u32(meta) };
    let heap_start = unsafe { flat_read_u16(meta + 0x04) };
    let boot_psp_seg = unsafe { flat_read_u16(meta + 0x06) };
    let prog_name_len = (unsafe { flat_read_u16(meta + 0x08) } as usize).min(128);
    let cmdtail_len = (unsafe { flat_read_u16(meta + 0x0A) } as usize).min(128);
    let env_len = (unsafe { flat_read_u16(meta + 0x0C) } as usize).min(512);
    let is_exe = unsafe { flat_read_u8(meta + 0x0E) } != 0;
    let reset_mcb = unsafe { flat_read_u8(meta + 0x0F) } != 0;

    let mut prog_name = [0u8; 128];
    let mut cmdtail = [0u8; 128];
    let mut parent_env = [0u8; 512];
    unsafe {
        core::ptr::copy_nonoverlapping((meta + 0x10) as *const u8, prog_name.as_mut_ptr(), prog_name_len);
        core::ptr::copy_nonoverlapping((meta + 0x90) as *const u8, cmdtail.as_mut_ptr(), cmdtail_len);
        core::ptr::copy_nonoverlapping((meta + 0x110) as *const u8, parent_env.as_mut_ptr(), env_len);
    }

    if reset_mcb {
        // Initial process boot: initialize DOS LowMem tables + fresh MCB chain.
        init_dos_lowmem(heap_start);
        let mut mem = FlatMcbMem;
        dos_abi::mcb::reset(&mut mem, heap_start);
    }

    let is_mz = is_exe
        && image_len >= 28
        && unsafe { flat_read_u8(DOS_BOOT_IMAGE_BASE) } == b'M'
        && unsafe { flat_read_u8(DOS_BOOT_IMAGE_BASE + 1) } == b'Z';

    let loaded = if is_mz {
        load_exe(
            heap_start,
            boot_psp_seg,
            DOS_BOOT_IMAGE_BASE,
            image_len,
            &parent_env[..env_len],
            &prog_name[..prog_name_len],
            &cmdtail[..cmdtail_len],
        )
    } else {
        load_com(
            heap_start,
            boot_psp_seg,
            DOS_BOOT_IMAGE_BASE,
            image_len,
            &parent_env[..env_len],
            &prog_name[..prog_name_len],
            &cmdtail[..cmdtail_len],
        )
    };

    // Unmap temporary boot image + metadata pages before entering the guest.
    if image_len > 0 {
        let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, image_len, 0);
    }
    let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_META_BASE, 4096, 0);

    let Some(res) = loaded else {
        let _ = os_syscall3(SYS_EXIT, 1, 0, 0);
        return;
    };

    let psp_seg = res[0] as u16;
    let d = dos_data();
    d.current_psp = psp_seg;
    d.dta = ((psp_seg as u32) << 4) + 0x80;
    if !reset_mcb {
        d.exec_child_psp = psp_seg;
    }
    *out = res;
}
