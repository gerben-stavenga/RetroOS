//! Ring-3 DOS `.COM` and MZ `.EXE` program loader + boot-time MCB/PSP/env setup.
//!
//! Runs in flat 32-bit Ring 3 (`USER_CS` / `USER_DS`) at `dos_boot_entry`
//! before handing off to VM86 via `rm_boot_enter_16`.

use arch_abi::{Regs, eflags};
use dos_abi::{
    DLL_DRIVE_COUNT, DLL_DRIVE_FLAG_VALID, DLL_DRIVE_PREFIX_STRIDE, DLL_EXC_TABLES_SIZE,
    DLL_PSP_CACHE_SLOTS, DOS_BOOT_IMAGE_BASE, DOS_BOOT_META_BASE, DOS_ENV_PARAS,
    DPMI_CLIENT_USE32, LOWMEM_ALLOC_MEDIA_ADDR, LOWMEM_BOOT_PSP_ADDR, LOWMEM_BOOT_PSP_SEG,
    LOWMEM_CDROM_HDR_ADDR, LOWMEM_CDROM_RETF_ADDR, LOWMEM_CDS_ADDR, LOWMEM_DDPT_ADDR,
    LOWMEM_DOS_DATA_BASE, LOWMEM_DOS_DATA_SIZE, LOWMEM_FIRST_MCB_ADDR, LOWMEM_INDOS_FLAG_ADDR,
    LOWMEM_LOL_ADDR, LOWMEM_SFT_ADDR, LOWMEM_VM86_SP_ADDR, LOWMEM_VM86_STACK_TOP, MAX_CALLBACKS,
    ROM_BIOS_INT09_OFF, ROM_BIOS_INT11_OFF, ROM_BIOS_INT12_OFF, ROM_BIOS_INT16_OFF,
    ROM_BIOS_INT1A_OFF, ROM_BIOS_INT33_OFF, ROM_IRET_OFF, ROM_SEG,
    ROM_VM86_EOI_MASTER_OFF, ROM_VM86_EOI_SLAVE_OFF, ROM_VM86_INT08_OFF, ROM_VM86_INT10_OFF,
    ROM_VM86_INT13_OFF, ROM_VM86_INT14_OFF, ROM_VM86_INT15_OFF, ROM_VM86_INT20_OFF,
    ROM_VM86_INT21_OFF, ROM_VM86_INT25_26_OFF, ROM_VM86_INT27_OFF, ROM_VM86_INT29_OFF,
    ROM_VM86_INT2F_OFF, ROM_VM86_INT7A_OFF, SharedLockedStack,
};

use crate::irq::{dos_data, main_stack_top, pm_vectors_addr, user_pf_ctx_mut};
use crate::{
    FlatMcbMem, SYS_CLOSE, SYS_EXECVE, SYS_EXIT, SYS_FORK, SYS_LSEEK, SYS_MMAP, SYS_MODIFY_LDT,
    SYS_MUNMAP, SYS_OPEN, SYS_WAITPID,
    SYS_READ, SYS_SIGRETURN, flat_read_u8, flat_read_u16, flat_read_u32, flat_write_u8,
    flat_write_u16, flat_write_u32, os_syscall3, os_syscall5, sel_read_u8, sel_write_u8,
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
            (0x20u8, ROM_VM86_INT20_OFF),
            (0x21u8, ROM_VM86_INT21_OFF),
            (0x25u8, ROM_VM86_INT25_26_OFF),
            (0x26u8, ROM_VM86_INT25_26_OFF),
            (0x27u8, ROM_VM86_INT27_OFF),
            (0x28u8, ROM_IRET_OFF),
            (0x29u8, ROM_VM86_INT29_OFF),
            (0x2Fu8, ROM_VM86_INT2F_OFF),
            (0x33u8, ROM_BIOS_INT33_OFF),
            (0x4Bu8, ROM_IRET_OFF),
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
        // INT 67h points into 0xFE60:0x0012 where 0xFE60:0x000A carries "EMMXXXX0".
        flat_write_u16(0x67u32 * 4, 0x0012);
        flat_write_u16(0x67u32 * 4 + 2, 0xFE60);

        flat_write_u16(0x2E * 4, ROM_IRET_OFF);
        flat_write_u16(0x2E * 4 + 2, ROM_SEG);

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
        // Push 0x0000 onto the .COM stack so `RET` jumps to PSP:0000 (`INT 20h`).
        flat_write_u16(((psp_seg as u32) << 4) + com_sp as u32, 0);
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
    let boot_viopl = unsafe { flat_read_u8(meta + 0x310) };
    let boot_xms32k = unsafe { flat_read_u8(meta + 0x311) } != 0;
    let boot_cpu_percent = unsafe { flat_read_u8(meta + 0x312) };
    if boot_viopl != 0 {
        crate::irq::set_viopl(boot_viopl);
    }
    crate::irq::set_xms_report_limit(if boot_xms32k { i16::MAX as u16 } else { u16::MAX });

    let mut prog_name = [0u8; 128];
    let mut cmdtail = [0u8; 128];
    let mut parent_env = [0u8; 512];
    unsafe {
        core::ptr::copy_nonoverlapping((meta + 0x10) as *const u8, prog_name.as_mut_ptr(), prog_name_len);
        core::ptr::copy_nonoverlapping((meta + 0x90) as *const u8, cmdtail.as_mut_ptr(), cmdtail_len);
        core::ptr::copy_nonoverlapping((meta + 0x110) as *const u8, parent_env.as_mut_ptr(), env_len);
    }
    let cpu_percent = if boot_cpu_percent != 0 {
        boot_cpu_percent
    } else {
        parse_dos_cpu_percent(&parent_env[..env_len])
    };
    if cpu_percent != 0 {
        crate::irq::set_cpu_limit(cpu_percent);
    }

    crate::ensure_dll_init();
    crate::gp::install();
    crate::video::init_emulated_vga();
    if reset_mcb {
        // Initial process boot: initialize DOS LowMem tables + fresh MCB chain.
        init_dos_lowmem(heap_start);
        crate::video::sync_bda_cursor_from_crtc();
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

// ============================================================================
// Ring-3 In-Process DOS EXEC (`AH=4Bh AL=00h/01h`), Exit (`AH=00h/4Ch`, `INT 20h`),
// TSR (`AH=31h`, `INT 27h`), and `AH=55h` Child PSP Return
// ============================================================================

const MAX_EXEC_DEPTH: usize = 8;
const LOWMEM_IN_DLL_ADDR: u32 = 0x177C;
const EXEC_SAVED_IVT_VECTORS: [u8; 11] =
    [0x13, 0x20, 0x21, 0x25, 0x26, 0x28, 0x29, 0x2E, 0x2F, 0x33, 0x67];

pub(crate) struct ExecCaller {
    pub is_vm86: bool,
    pub use32: bool,
    pub regs: Regs,
    pub dll_sp: u32,
    pub bridge_sp: u16,
}

pub(crate) enum ExecResult {
    Ok,
    Err(u16),
}

#[derive(Clone, Copy)]
struct DpmiSnapshot {
    active: u8,
    owner: u32,
    mem_start: u32,
    exc_depth: u32,
    saved_rm_psp: u16,
    saved_rm_env: u16,
    env_ldt_idx: u16,
    client_use32: u8,
}

impl DpmiSnapshot {
    const ZERO: Self = Self {
        active: 0,
        owner: 0,
        mem_start: 0,
        exc_depth: 0,
        saved_rm_psp: 0,
        saved_rm_env: 0,
        env_ldt_idx: 0,
        client_use32: 0,
    };

    fn capture() -> Self {
        let d = dos_data();
        Self {
            active: d.dpmi_active,
            owner: d.dpmi_owner,
            mem_start: d.dpmi_mem_start,
            exc_depth: d.dpmi_exc_depth,
            saved_rm_psp: d.dpmi_saved_rm_psp,
            saved_rm_env: d.dpmi_saved_rm_env,
            env_ldt_idx: d.dpmi_env_ldt_idx,
            client_use32: d.dpmi_client_use32,
        }
    }

    fn restore(&self) {
        let d = dos_data();
        d.dpmi_active = self.active;
        d.dpmi_owner = self.owner;
        d.dpmi_mem_start = self.mem_start;
        d.dpmi_exc_depth = self.exc_depth;
        d.dpmi_saved_rm_psp = self.saved_rm_psp;
        d.dpmi_saved_rm_env = self.saved_rm_env;
        d.dpmi_env_ldt_idx = self.env_ldt_idx;
        d.dpmi_client_use32 = self.client_use32;
        unsafe { flat_write_u8(DPMI_CLIENT_USE32, self.client_use32) };
    }

    fn clear() {
        Self::ZERO.restore();
    }
}

/// Exit-code bit set when a forked child took over its parent's execution
/// (via a TSR `INT 21h AH=31h` / `INT 27h`) and later exited. The parked
/// parent sees this bit in `SYS_WAITPID` and cascades `SYS_EXIT`.
const TSR_CONTINUED_BIT: u32 = 0x10000;

static mut TOOK_OVER_PARENT: bool = false;
static mut FORK_NEXT_EXEC: bool = false;
static mut IN_FORKED_SESSION: bool = false;

pub(crate) fn set_fork_next_exec(enable: bool) {
    unsafe { FORK_NEXT_EXEC = enable; }
}

fn take_fork_next_exec() -> bool {
    unsafe {
        let v = FORK_NEXT_EXEC;
        FORK_NEXT_EXEC = false;
        v
    }
}

fn parse_dos_cpu_percent(env: &[u8]) -> u8 {
    for entry in env.split(|&b| b == 0).take_while(|s| !s.is_empty()) {
        let Some(eq) = entry.iter().position(|&b| b == b'=') else { continue };
        if !entry[..eq].eq_ignore_ascii_case(b"DOS_CPU_PERCENT") { continue; }
        let value = &entry[eq + 1..];
        let percent = value.iter().try_fold(0u8, |n, &b| {
            if !b.is_ascii_digit() { return None; }
            n.checked_mul(10)?.checked_add(b - b'0')
        });
        if let Some(percent @ 1..=100) = percent {
            return percent;
        }
        break;
    }
    0
}

#[derive(Clone, Copy)]
struct DosExecParent {
    regs: Regs,
    psp: u16,
    child_psp: u16,
    dta: u32,
    dll_sp: u32,
    bridge_sp: u16,
    pm_mode: bool,
    forked: bool,
    cpu_limit: u8,
    ivt_vectors: [(u8, u16, u16); EXEC_SAVED_IVT_VECTORS.len()],
    pm_vectors: [u8; 256 * 8],
    psp_cache: [u8; DLL_PSP_CACHE_SLOTS * 4],
    cb_table: [u8; MAX_CALLBACKS * 16],
    exc_tables: [u8; DLL_EXC_TABLES_SIZE],
    locked_stack: SharedLockedStack,
    dpmi: DpmiSnapshot,
}

static mut EXEC_STACK: core::mem::MaybeUninit<[DosExecParent; MAX_EXEC_DEPTH]> =
    core::mem::MaybeUninit::zeroed();
static mut EXEC_DEPTH: usize = 0;

#[inline]
fn guest_read_u8(is_vm86: bool, use32: bool, seg: u16, off: u32) -> u8 {
    if is_vm86 {
        unsafe { flat_read_u8(((seg as u32) << 4).wrapping_add(off & 0xFFFF)) }
    } else {
        let o = if use32 { off } else { off & 0xFFFF };
        unsafe { sel_read_u8(seg, o) }
    }
}

#[inline]
fn guest_read_u16(is_vm86: bool, use32: bool, seg: u16, off: u32) -> u16 {
    let lo = guest_read_u8(is_vm86, use32, seg, off) as u16;
    let hi = guest_read_u8(is_vm86, use32, seg, off.wrapping_add(1)) as u16;
    lo | (hi << 8)
}

#[inline]
fn guest_write_u16(is_vm86: bool, use32: bool, seg: u16, off: u32, val: u16) {
    if is_vm86 {
        let addr = ((seg as u32) << 4).wrapping_add(off & 0xFFFF);
        unsafe { flat_write_u16(addr, val) };
    } else {
        let o = if use32 { off } else { off & 0xFFFF };
        unsafe {
            sel_write_u8(seg, o, val as u8);
            sel_write_u8(seg, o.wrapping_add(1), (val >> 8) as u8);
        }
    }
}

fn snapshot_parent_env(env_seg: u16, out: &mut [u8; 512]) -> usize {
    if env_seg == 0 {
        return 0;
    }
    let base = (env_seg as u32) << 4;
    let mut len = 0usize;
    let mut prev_nul = false;
    while len < out.len() {
        let b = unsafe { flat_read_u8(base + len as u32) };
        out[len] = b;
        len += 1;
        if b == 0 && prev_nul {
            break;
        }
        prev_nul = b == 0;
    }
    len
}

fn prevalidate_mz(image_base: u32, image_len: u32, first_mcb: u16) -> Result<(), u16> {
    let w = |off: u32| unsafe { flat_read_u16(image_base + off) };
    let last_page = w(0x02) as u32;
    let total_pages = w(0x04) as u32;
    let reloc_count = w(0x06) as u32;
    let hdr_paras = w(0x08) as u32;
    let min_extra = w(0x0A);
    let reloc_off = w(0x18) as u32;
    let file_size = if last_page == 0 {
        total_pages.saturating_mul(512)
    } else {
        total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page)
    };
    let hdr_size = hdr_paras.saturating_mul(16);
    let load_size = file_size.saturating_sub(hdr_size);
    let reloc_end = reloc_off.saturating_add(reloc_count.saturating_mul(4));
    if hdr_size > image_len || load_size > image_len - hdr_size || reloc_end > image_len {
        return Err(11);
    }
    let load_paras = load_size.div_ceil(16) as u16;
    let floor = 0x10u16.saturating_add(load_paras).saturating_add(min_extra);
    let avail = dos_abi::mcb::largest_free(&mut FlatMcbMem, first_mcb);
    if avail < floor.saturating_add(DOS_ENV_PARAS + 2) {
        return Err(8);
    }
    Ok(())
}

/// Detect foreign (non-DOS) executables that the kernel's `SYS_EXECVE` runs:
/// Linux ELF, OS/2 LX, Win16 NE (target OS 2/4), and Win32 PE (excluding
/// genuine dual-mode DOS+PE binaries like COMANCHE.EXE whose MZ payload ends
/// before the PE header).
fn is_foreign_binary(fd: u32, image_len: u32) -> bool {
    let mut hdr = [0u8; 0x40];
    let n = os_syscall3(SYS_READ, fd, hdr.as_mut_ptr() as u32, image_len.min(0x40));
    if n < 2 {
        return false;
    }
    if n >= 4 && hdr[0..4] == [0x7F, b'E', b'L', b'F'] {
        return true;
    }
    if &hdr[0..2] == b"LX" {
        return true;
    }
    if &hdr[0..2] != b"MZ" || n < 0x40 {
        return false;
    }
    let lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]);
    if lfanew < 0x40 || lfanew.saturating_add(4) > image_len {
        return false;
    }
    if os_syscall3(SYS_LSEEK, fd, lfanew, 0) < 0 {
        return false;
    }
    let mut sig = [0u8; 4];
    if os_syscall3(SYS_READ, fd, sig.as_mut_ptr() as u32, 4) < 4 {
        return false;
    }
    if &sig[0..2] == b"LX" {
        return true;
    }
    if &sig[0..2] == b"NE" {
        let os_off = lfanew.saturating_add(0x36);
        if os_off < image_len && os_syscall3(SYS_LSEEK, fd, os_off, 0) >= 0 {
            let mut target_os = [0u8; 1];
            if os_syscall3(SYS_READ, fd, target_os.as_mut_ptr() as u32, 1) == 1 {
                return matches!(target_os[0], 2 | 4);
            }
        }
        return false;
    }
    if &sig == b"PE\0\0" {
        // Mirror kernel `exec::has_dos_payload`: dual-mode DOS+PE executables
        // have a full MZ payload ending at or before `lfanew` (excluding Open
        // Watcom's message-only stub).
        let word = |at: usize| u16::from_le_bytes([hdr[at], hdr[at + 1]]) as u32;
        let last_page = word(2);
        let pages = word(4);
        let header_bytes = word(8) * 16;
        if let Some(image_bytes) = pages
            .checked_sub(1)
            .and_then(|w| w.checked_mul(512))
            .and_then(|w| w.checked_add(if last_page == 0 { 512 } else { last_page }))
            && header_bytes < image_bytes
            && image_bytes <= lfanew
            && image_bytes <= image_len
        {
            let entry = header_bytes
                .saturating_add(word(22) * 16)
                .saturating_add(word(20));
            const WATCOM_STUB: &[u8; 14] =
                b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21";
            if entry.saturating_add(14) <= image_len
                && os_syscall3(SYS_LSEEK, fd, entry, 0) >= 0
            {
                let mut stub = [0u8; 14];
                if os_syscall3(SYS_READ, fd, stub.as_mut_ptr() as u32, 14) == 14
                    && &stub == WATCOM_STUB
                {
                    return true;
                }
            }
            return false;
        }
        return true;
    }
    false
}

/// Ring-3 DOS `INT 21h AH=4Bh AL=00h` (load & execute) and `AL=01h` (load only).
pub(crate) fn exec_int21_4b(
    al: u8,
    ds: u16,
    edx: u32,
    es: u16,
    ebx: u32,
    caller: &ExecCaller,
) -> ExecResult {
    if al != 0x00 && al != 0x01 {
        return ExecResult::Err(1);
    }

    let mut raw_name = [0u8; 128];
    let name_len = crate::dfs::read_guest_asciiz(caller.is_vm86, caller.use32, ds, edx, &mut raw_name);
    if name_len == 0 {
        return ExecResult::Err(2);
    }

    // Read parameter block at ES:(E)BX.
    let req_env_seg = guest_read_u16(caller.is_vm86, caller.use32, es, ebx);
    let cmdtail_off = guest_read_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(2)) as u32;
    let cmdtail_seg = guest_read_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(4));
    let tail_len = guest_read_u8(caller.is_vm86, false, cmdtail_seg, cmdtail_off) as usize;
    let copy_len = tail_len.min(127);
    let mut tail = [0u8; 128];
    for i in 0..copy_len {
        tail[i] = guest_read_u8(caller.is_vm86, false, cmdtail_seg, cmdtail_off.wrapping_add(1 + i as u32));
    }

    // Resolve DOS path -> VFS path and open.
    let mut abs_dos = [0u8; 128];
    let Ok(abs_len) = crate::dfs::resolve_dos_path(&raw_name[..name_len], &mut abs_dos) else {
        return ExecResult::Err(2);
    };
    let mut vfs_path = [0u8; dos_abi::VFS_PATH_CAPACITY];
    let Ok((vfs_len, _)) = crate::dfs::to_vfs_path(&abs_dos[..abs_len], false, &mut vfs_path) else {
        return ExecResult::Err(2);
    };
    let fd = os_syscall5(SYS_OPEN, vfs_path.as_ptr() as u32, vfs_len as u32, 0, 0, 0);
    if fd < 0 {
        return ExecResult::Err(2);
    }
    let size_i = os_syscall3(SYS_LSEEK, fd as u32, 0, 2);
    if size_i <= 0 {
        let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
        return ExecResult::Err(2);
    }
    let image_len = size_i as u32;
    let _ = os_syscall3(SYS_LSEEK, fd as u32, 0, 0);

    // Check for foreign binary (Linux ELF, Win32 PE, Win16 NE, OS/2 LX) -> fork + SYS_EXECVE.
    if is_foreign_binary(fd as u32, image_len) {
        let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
        let mut cwd_dos = [0u8; 128];
        let mut cwd_vfs = [0u8; dos_abi::VFS_PATH_CAPACITY];
        let cwd_len = crate::dfs::resolve_dos_path(b".", &mut cwd_dos)
            .ok()
            .and_then(|n| crate::dfs::to_vfs_path(&cwd_dos[..n], false, &mut cwd_vfs).ok())
            .map_or(0, |(n, _)| n);
        let pid = os_syscall3(SYS_FORK, 0, 0, 0);
        if pid == 0 {
            let ipc = unsafe {
                core::slice::from_raw_parts_mut(crate::ipc_ptr(), 4096)
            };
            ipc[0..2].copy_from_slice(&(vfs_len as u16).to_le_bytes());
            ipc[2..4].copy_from_slice(&(copy_len as u16).to_le_bytes());
            ipc[4..6].copy_from_slice(&0u16.to_le_bytes());
            ipc[6..8].copy_from_slice(&(cwd_len as u16).to_le_bytes());
            ipc[8..10].copy_from_slice(&0u16.to_le_bytes());
            ipc[10..12].copy_from_slice(&0u16.to_le_bytes());
            let mut off = 12usize;
            ipc[off..off + vfs_len].copy_from_slice(&vfs_path[..vfs_len]);
            off += vfs_len;
            ipc[off..off + copy_len].copy_from_slice(&tail[..copy_len]);
            off += copy_len;
            ipc[off..off + cwd_len].copy_from_slice(&cwd_vfs[..cwd_len]);
            let _ = os_syscall3(SYS_EXECVE, 0, 0, 0);
            let _ = os_syscall3(SYS_EXIT, 127, 0, 0);
            loop {}
        }
        if pid > 0 {
            let rc = os_syscall3(SYS_WAITPID, pid as u32, 0, 0);
            if rc == 0 {
                // Child was backgrounded by an OSD task switch back to the parent.
                crate::irq::set_last_child_status(0);
                return ExecResult::Ok;
            }
            let ipc = unsafe {
                core::slice::from_raw_parts(crate::ipc_ptr() as *const u8, 4)
            };
            let status = u32::from_le_bytes([ipc[0], ipc[1], ipc[2], ipc[3]]);
            crate::irq::set_last_child_status(status as u16);
            return ExecResult::Ok;
        }
        return ExecResult::Err(8);
    }

    // Map temporary buffer at DOS_BOOT_IMAGE_BASE and read the full image.
    let map_len = (image_len.saturating_add(0xFFF)) & !0xFFF;
    let mapped = os_syscall5(SYS_MMAP, DOS_BOOT_IMAGE_BASE, map_len, 3, u32::MAX, 0);
    if mapped < 0 {
        let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
        return ExecResult::Err(8);
    }
    let _ = os_syscall3(SYS_LSEEK, fd as u32, 0, 0);
    let mut read_done = 0u32;
    while read_done < image_len {
        let rc = os_syscall3(
            SYS_READ,
            fd as u32,
            DOS_BOOT_IMAGE_BASE.wrapping_add(read_done),
            image_len - read_done,
        );
        if rc <= 0 {
            break;
        }
        read_done += rc as u32;
    }
    let _ = os_syscall3(SYS_CLOSE, fd as u32, 0, 0);
    if read_done < image_len {
        let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);
        return ExecResult::Err(11);
    }

    let first_mcb = unsafe { flat_read_u16(LOWMEM_FIRST_MCB_ADDR) };
    let is_exe = image_len >= 28
        && unsafe { flat_read_u8(DOS_BOOT_IMAGE_BASE) } == b'M'
        && unsafe { flat_read_u8(DOS_BOOT_IMAGE_BASE + 1) } == b'Z';
    if is_exe {
        if let Err(code) = prevalidate_mz(DOS_BOOT_IMAGE_BASE, image_len, first_mcb) {
            let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);
            return ExecResult::Err(code);
        }
    }

    // Snapshot parent's environment block.
    let d = dos_data();
    let parent_rm_psp = d.current_psp;
    let parent_env_seg = if d.dpmi_active != 0
        && d.dpmi_env_ldt_idx != 0
        && d.dpmi_saved_rm_psp == parent_rm_psp
    {
        d.dpmi_saved_rm_env
    } else {
        unsafe { flat_read_u16(((parent_rm_psp as u32) << 4) + 0x2C) }
    };
    let mut parent_env = [0u8; 512];
    let parent_env_len = snapshot_parent_env(parent_env_seg, &mut parent_env);

    // AL=01h: Load Program Without Executing (debugger / loader API).
    if al == 0x01 {
        let mut mem = FlatMcbMem;
        let (env_seg, own_env) = if req_env_seg != 0 {
            (req_env_seg, false)
        } else {
            let Ok(seg) = dos_abi::mcb::alloc(&mut mem, first_mcb, parent_rm_psp, DOS_ENV_PARAS, 0) else {
                let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);
                return ExecResult::Err(8);
            };
            fill_env((seg as u32) << 4, &parent_env[..parent_env_len], &abs_dos[..abs_len]);
            (seg, true)
        };

        let avail = dos_abi::mcb::largest_free(&mut mem, first_mcb);
        let loaded = if is_exe {
            let w = |off: u32| unsafe { flat_read_u16(DOS_BOOT_IMAGE_BASE + off) };
            let last_page = w(0x02) as u32;
            let total_pages = w(0x04) as u32;
            let reloc_count = w(0x06) as u32;
            let hdr_paras = w(0x08) as u32;
            let min_extra = w(0x0A);
            let max_extra = w(0x0C);
            let exe_ss = w(0x0E);
            let exe_sp = w(0x10);
            let exe_ip = w(0x14);
            let exe_cs = w(0x16);
            let reloc_off = w(0x18) as u32;
            let file_size = if last_page == 0 {
                total_pages.saturating_mul(512)
            } else {
                total_pages.saturating_sub(1).saturating_mul(512).saturating_add(last_page)
            };
            let hdr_size = hdr_paras.saturating_mul(16);
            let load_size = file_size.saturating_sub(hdr_size);
            let load_paras = load_size.div_ceil(16) as u16;
            let floor = 0x10u16.saturating_add(load_paras).saturating_add(min_extra);
            let ceiling = 0x10u16.saturating_add(load_paras).saturating_add(max_extra);
            let want = avail.min(ceiling);
            (want >= floor)
                .then(|| dos_abi::mcb::alloc(&mut mem, first_mcb, parent_rm_psp, want, 0).ok())
                .flatten()
                .map(|seg| {
                    let reloc_seg = seg.wrapping_add(0x10);
                    let load_base = (reloc_seg as u32) << 4;
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (DOS_BOOT_IMAGE_BASE + hdr_size) as *const u8,
                            load_base as *mut u8,
                            load_size as usize,
                        );
                    }
                    for i in 0..reloc_count {
                        let entry = reloc_off + i * 4;
                        let off = w(entry) as u32;
                        let rseg = w(entry + 2) as u32;
                        let addr = load_base.wrapping_add((rseg << 4) + off);
                        let v = unsafe { flat_read_u16(addr) };
                        unsafe { flat_write_u16(addr, v.wrapping_add(reloc_seg)) };
                    }
                    (seg, want, reloc_seg.wrapping_add(exe_cs), exe_ip, reloc_seg.wrapping_add(exe_ss), exe_sp)
                })
        } else {
            let com_paras = image_len.min(0xFF00).div_ceil(16) as u16;
            let floor = 0x10u16.saturating_add(com_paras).max(0x20);
            (avail >= floor)
                .then(|| dos_abi::mcb::alloc(&mut mem, first_mcb, parent_rm_psp, avail, 0).ok())
                .flatten()
                .map(|seg| {
                    let load_base = ((seg as u32) << 4) + 0x100;
                    let copy_n = (image_len as usize).min(0xFF00);
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            DOS_BOOT_IMAGE_BASE as *const u8,
                            load_base as *mut u8,
                            copy_n,
                        );
                    }
                    let sp = if avail >= 0x1000 { 0xFFFE } else { (avail << 4).saturating_sub(2) };
                    unsafe { flat_write_u16(((seg as u32) << 4) + sp as u32, 0) };
                    (seg, avail, seg, 0x0100, seg, sp)
                })
        };

        let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);

        let Some((psp_seg, alloc_paras, init_cs, init_ip, init_ss, init_sp)) = loaded else {
            if own_env {
                let _ = dos_abi::mcb::free(&mut mem, first_mcb, env_seg);
            }
            return ExecResult::Err(8);
        };

        if own_env {
            unsafe { flat_write_u16(((env_seg.wrapping_sub(1) as u32) << 4) + 1, psp_seg) };
        }
        unsafe { flat_write_u16(((psp_seg.wrapping_sub(1) as u32) << 4) + 1, psp_seg) };

        init_psp(psp_seg, env_seg, parent_rm_psp, &tail[..copy_len]);
        let psp_base = (psp_seg as u32) << 4;
        unsafe {
            flat_write_u16(psp_base + 0x02, psp_seg.saturating_add(alloc_paras));
            flat_write_u32(psp_base + 0x0A, flat_read_u32(0x22 * 4));
        }

        let child_sp = init_sp.wrapping_sub(2);
        unsafe { flat_write_u16(((init_ss as u32) << 4) + child_sp as u32, 0) };
        guest_write_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(0x0E), child_sp);
        guest_write_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(0x10), init_ss);
        guest_write_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(0x12), init_ip);
        guest_write_u16(caller.is_vm86, caller.use32, es, ebx.wrapping_add(0x14), init_cs);

        d.current_psp = psp_seg;
        d.dta = psp_base + 0x80;
        return ExecResult::Ok;
    }

    // AL=00h: Load and Execute Program in-process.
    let depth = unsafe { EXEC_DEPTH };
    if depth >= MAX_EXEC_DEPTH {
        let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);
        return ExecResult::Err(8);
    }

    let parent_pm_mode = !caller.is_vm86;

    // Save parent state into EXEC_STACK[depth].
    let mut parent_ivt = [(0u8, 0u16, 0u16); EXEC_SAVED_IVT_VECTORS.len()];
    for (slot, &int_num) in parent_ivt.iter_mut().zip(EXEC_SAVED_IVT_VECTORS.iter()) {
        let off = unsafe { flat_read_u16((int_num as u32) * 4) };
        let seg = unsafe { flat_read_u16((int_num as u32) * 4 + 2) };
        *slot = (int_num, off, seg);
    }

    let mut parent_pm_vectors = [0u8; 256 * 8];
    unsafe {
        core::ptr::copy_nonoverlapping(
            pm_vectors_addr() as *const u8,
            parent_pm_vectors.as_mut_ptr(),
            256 * 8,
        );
    }
    let mut parent_exc_tables = [0u8; DLL_EXC_TABLES_SIZE];
    unsafe {
        core::ptr::copy_nonoverlapping(
            d.exc_vectors.as_ptr(),
            parent_exc_tables.as_mut_ptr(),
            DLL_EXC_TABLES_SIZE,
        );
    }
    let parent_locked_stack = d.locked_stack;
    let parent_dpmi = DpmiSnapshot::capture();

    // Fork-on-4Bh (AL=00h) when requested by COMMAND.COM: isolate the external
    // app in its own OS process so a crashing or misbehaving DOS app cannot
    // corrupt the parent shell. Plain DOS 4Bh (e.g. DN.COM -> DN.PRG, which
    // communicates via INT 2Fh into DN.COM's low memory) runs in-process.
    let mut forked = false;
    if al == 0x00 && take_fork_next_exec() && !unsafe { IN_FORKED_SESSION } {
        let pid = os_syscall3(SYS_FORK, 0, 0, 0);
        if pid > 0 {
            let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);
            let rc = os_syscall3(SYS_WAITPID, pid as u32, 0, 0);
            if rc == 0 {
                // Child was backgrounded by an OSD task switch back to the parent.
                crate::irq::set_last_child_status(0);
                return ExecResult::Ok;
            }
            let ipc = unsafe {
                core::slice::from_raw_parts(crate::ipc_ptr() as *const u8, 4)
            };
            let status = u32::from_le_bytes([ipc[0], ipc[1], ipc[2], ipc[3]]);
            if status & TSR_CONTINUED_BIT != 0 {
                let cascade = (status & 0xFFFF)
                    | if unsafe { TOOK_OVER_PARENT } { TSR_CONTINUED_BIT } else { 0 };
                let _ = os_syscall3(SYS_EXIT, cascade, 0, 0);
                loop {}
            }
            crate::irq::set_last_child_status(status as u16);
            return ExecResult::Ok;
        }
        if pid == 0 {
            forked = true;
            unsafe { IN_FORKED_SESSION = true; }
            crate::video::init_emulated_vga();
        }
    }

    let parent = DosExecParent {
        regs: caller.regs,
        psp: parent_rm_psp,
        child_psp: d.exec_child_psp,
        dta: d.dta,
        dll_sp: caller.dll_sp,
        bridge_sp: caller.bridge_sp,
        pm_mode: parent_pm_mode,
        forked,
        cpu_limit: crate::irq::cpu_limit(),
        ivt_vectors: parent_ivt,
        pm_vectors: parent_pm_vectors,
        psp_cache: d.psp_cache,
        cb_table: d.cb_table,
        exc_tables: parent_exc_tables,
        locked_stack: parent_locked_stack,
        dpmi: parent_dpmi,
    };

    // Load the child .COM or .EXE before tearing down kernel EXEC scope so OOM
    // returns cleanly to the parent without disturbing parent state.
    let loaded = if is_exe {
        load_exe(
            first_mcb,
            parent_rm_psp,
            DOS_BOOT_IMAGE_BASE,
            image_len,
            &parent_env[..parent_env_len],
            &abs_dos[..abs_len],
            &tail[..copy_len],
        )
    } else {
        load_com(
            first_mcb,
            parent_rm_psp,
            DOS_BOOT_IMAGE_BASE,
            image_len,
            &parent_env[..parent_env_len],
            &abs_dos[..abs_len],
            &tail[..copy_len],
        )
    };
    let _ = os_syscall3(SYS_MUNMAP, DOS_BOOT_IMAGE_BASE, map_len, 0);

    let Some([child_psp_u32, child_ss, child_sp, child_cs, child_ip]) = loaded else {
        return ExecResult::Err(8);
    };
    let child_psp = child_psp_u32 as u16;

    // Push kernel EXEC scope (captures FDs, LDT, VIF, pm_dos, cpu_pacer, window_hidden).
    crate::vif::reset();
    crate::unmap_all_fast_files();
    let _ = os_syscall3(SYS_MODIFY_LDT, 5, 0, 0);

    // Commit parent onto EXEC_STACK and reset Ring-3 PM/DPMI state for the child.
    unsafe {
        (&raw mut EXEC_STACK).cast::<DosExecParent>().add(depth).write(parent);
        EXEC_DEPTH = depth + 1;
    }

    d.psp_cache.fill(0);
    d.cb_table.fill(0);
    unsafe {
        core::ptr::write_bytes(d.exc_vectors.as_mut_ptr(), 0, DLL_EXC_TABLES_SIZE);
    }
    d.ldt_valid.fill(0);
    d.locked_stack = SharedLockedStack::new_with_stacks(
        parent_locked_stack.pm_fresh_sp,
        parent_locked_stack.rm_fresh_seg,
        parent_locked_stack.rm_fresh_sp,
    );
    DpmiSnapshot::clear();

    if parent_pm_mode {
        for &int_num in EXEC_SAVED_IVT_VECTORS.iter() {
            let (seg, off) = match int_num {
                0x13 => (ROM_SEG, ROM_VM86_INT13_OFF),
                0x20 => (ROM_SEG, ROM_VM86_INT20_OFF),
                0x21 => (ROM_SEG, ROM_VM86_INT21_OFF),
                0x25 | 0x26 => (ROM_SEG, ROM_VM86_INT25_26_OFF),
                0x28 => (ROM_SEG, ROM_IRET_OFF),
                0x29 => (ROM_SEG, ROM_VM86_INT29_OFF),
                0x2F => (ROM_SEG, ROM_VM86_INT2F_OFF),
                0x33 => (ROM_SEG, ROM_BIOS_INT33_OFF),
                0x67 => (0xFE60, 0x0012),
                _ => (ROM_SEG, ROM_IRET_OFF),
            };
            unsafe {
                flat_write_u16((int_num as u32) * 4, off);
                flat_write_u16((int_num as u32) * 4 + 2, seg);
            }
        }
    }

    d.current_psp = child_psp;
    d.dta = ((child_psp as u32) << 4) + 0x80;
    d.exec_child_psp = child_psp;
    d.has_exec_parent = 1;
    d.sp = main_stack_top();
    unsafe {
        flat_write_u16(LOWMEM_VM86_SP_ADDR, LOWMEM_VM86_STACK_TOP as u16);
        flat_write_u8(LOWMEM_IN_DLL_ADDR, 0);
    }

    // Transfer directly into the child VM86 program via SYS_SIGRETURN(6).
    crate::gp::sync_passthrough();
    let viopl = u32::from(crate::irq::viopl().clamp(1, 3));
    let ctx = user_pf_ctx_mut();
    *ctx = Regs::empty();
    ctx.ds = u64::from(child_psp);
    ctx.es = u64::from(child_psp);
    ctx.frame.cs = u64::from(child_cs);
    ctx.frame.rip = u64::from(child_ip);
    ctx.frame.ss = u64::from(child_ss);
    ctx.frame.rsp = u64::from(child_sp);
    ctx.frame.rflags = u64::from(
        eflags::VM_FLAG | eflags::IF_FLAG | eflags::VIF_FLAG | 0x2 | (viopl << eflags::IOPL_SHIFT),
    );
    crate::gp::publish_vcpu(ctx);
    let _ = os_syscall3(SYS_SIGRETURN, 6, 0, 0);
    ExecResult::Ok
}

/// Terminate the current DOS program (`AH=00h`/`4Ch`/`31h`, `INT 20h`, `INT 27h`).
/// Handles in-process `EXEC` return, `AH=55h` child PSP return, or top-level `SYS_EXIT`.
pub(crate) fn exec_terminate(status: u16, resident_paras: Option<u16>, caller: &ExecCaller) {
    let d = dos_data();
    let depth = unsafe { EXEC_DEPTH };
    if depth > 0 && d.exec_child_psp != 0 && d.exec_child_psp == d.current_psp {
        let child_psp = d.current_psp;
        let preserve_pm = resident_paras.is_some();
        crate::irq::set_last_child_status(status);

        let parent = unsafe {
            EXEC_DEPTH = depth - 1;
            (&raw const EXEC_STACK).cast::<DosExecParent>().add(depth - 1).read()
        };
        if parent.forked {
            if resident_paras.is_none() {
                let _ = os_syscall3(SYS_EXIT, u32::from(status), 0, 0);
                loop {}
            }
            unsafe { TOOK_OVER_PARENT = true; }
        }
        d.has_exec_parent = u8::from(depth > 1);
        d.current_psp = parent.psp;
        d.dta = parent.dta;
        d.exec_child_psp = parent.child_psp;

        let first_mcb = unsafe { flat_read_u16(LOWMEM_FIRST_MCB_ADDR) };
        if let Some(keep) = resident_paras {
            dos_abi::mcb::keep_resident(&mut FlatMcbMem, first_mcb, child_psp, keep, child_psp);
        } else {
            dos_abi::mcb::free_by_owner(&mut FlatMcbMem, first_mcb, child_psp);
        }

        if parent.pm_mode && !preserve_pm {
            for &(int_num, off, seg) in parent.ivt_vectors.iter() {
                unsafe {
                    flat_write_u16((int_num as u32) * 4, off);
                    flat_write_u16((int_num as u32) * 4 + 2, seg);
                }
            }
        }

        let child_dpmi_active = d.dpmi_active != 0;
        let child_dpmi_owner = d.dpmi_owner;
        crate::unmap_all_fast_files();
        let kept_child_pm = os_syscall3(SYS_MODIFY_LDT, 6, u32::from(preserve_pm), 0) > 0;
        if !kept_child_pm {
            crate::vif::reset();
        }
        if kept_child_pm {
            if parent.dpmi.active != 0 {
                crate::extmem::release_owner(parent.dpmi.owner);
            }
        } else {
            if child_dpmi_active {
                crate::extmem::release_owner(child_dpmi_owner);
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    parent.pm_vectors.as_ptr(),
                    pm_vectors_addr() as *mut u8,
                    256 * 8,
                );
                core::ptr::copy_nonoverlapping(
                    parent.exc_tables.as_ptr(),
                    d.exc_vectors.as_mut_ptr(),
                    DLL_EXC_TABLES_SIZE,
                );
            }
            parent.dpmi.restore();
            d.ldt_valid.fill(0);
            d.psp_cache = parent.psp_cache;
            d.cb_table = parent.cb_table;
            d.locked_stack = parent.locked_stack;
        }

        d.sp = parent.dll_sp;
        crate::irq::set_cpu_limit(parent.cpu_limit);
        unsafe {
            flat_write_u16(LOWMEM_VM86_SP_ADDR, parent.bridge_sp);
            flat_write_u8(
                LOWMEM_IN_DLL_ADDR,
                u8::from(parent.bridge_sp != LOWMEM_VM86_STACK_TOP as u16),
            );
        }

        let ctx = user_pf_ctx_mut();
        *ctx = parent.regs;
        crate::gp::publish_vcpu(ctx);
        let _ = os_syscall3(SYS_SIGRETURN, 6, 0, 0);
        return;
    }

    // Check for AH=55h manually-created child PSP in VM86.
    if caller.is_vm86 {
        let child_seg = d.current_psp;
        let child_base = (child_seg as u32) << 4;
        let int20 = unsafe { flat_read_u16(child_base) };
        let parent_psp = unsafe { flat_read_u16(child_base + 0x16) };
        let term_addr = unsafe { flat_read_u32(child_base + 0x0A) };
        if int20 == 0x20CD && parent_psp != child_seg && term_addr != 0 {
            let parent_base = (parent_psp as u32) << 4;
            let p_int20 = unsafe { flat_read_u16(parent_base) };
            let saved_ss_sp = unsafe { flat_read_u32(parent_base + 0x2E) };
            if p_int20 == 0x20CD && saved_ss_sp != 0 {
                let ctrl_break = unsafe { flat_read_u32(child_base + 0x0E) };
                let crit_err = unsafe { flat_read_u32(child_base + 0x12) };
                unsafe {
                    flat_write_u32(0x22 * 4, term_addr);
                    flat_write_u32(0x23 * 4, ctrl_break);
                    flat_write_u32(0x24 * 4, crit_err);
                }
                d.current_psp = parent_psp;
                crate::irq::set_last_child_status(status);

                let first_mcb = unsafe { flat_read_u16(LOWMEM_FIRST_MCB_ADDR) };
                if let Some(keep) = resident_paras {
                    if dos_abi::mcb::contains_block(&FlatMcbMem, first_mcb, child_seg) {
                        let _ = dos_abi::mcb::resize(&mut FlatMcbMem, first_mcb, child_seg, keep.max(6));
                    }
                } else {
                    dos_abi::mcb::free_by_owner(&mut FlatMcbMem, first_mcb, child_seg);
                }

                d.sp = caller.dll_sp;
                unsafe {
                    flat_write_u16(LOWMEM_VM86_SP_ADDR, caller.bridge_sp);
                    flat_write_u8(
                        LOWMEM_IN_DLL_ADDR,
                        u8::from(caller.bridge_sp != LOWMEM_VM86_STACK_TOP as u16),
                    );
                }

                let ss = (saved_ss_sp >> 16) as u16;
                let sp = (saved_ss_sp as u16).wrapping_add(6);
                let ctx = user_pf_ctx_mut();
                *ctx = caller.regs;
                ctx.frame.cs = u64::from((term_addr >> 16) as u16);
                ctx.frame.rip = u64::from(term_addr as u16);
                ctx.frame.ss = u64::from(ss);
                ctx.frame.rsp = u64::from(sp);
                let viopl = u32::from(crate::irq::viopl().clamp(1, 3));
                ctx.frame.rflags = u64::from(
                    eflags::VM_FLAG | eflags::IF_FLAG | 0x2 | (viopl << eflags::IOPL_SHIFT),
                );
                crate::gp::publish_vcpu(ctx);
                let _ = os_syscall3(SYS_SIGRETURN, 6, 0, 0);
                return;
            }
        }
    }

    let code = u32::from(status)
        | if unsafe { TOOK_OVER_PARENT } { TSR_CONTINUED_BIT } else { 0 };
    let _ = os_syscall3(SYS_EXIT, code, 0, 0);
}
