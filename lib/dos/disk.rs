//! Ring-3 BIOS `INT 13h` disk services over `/dev/fd0` and `/dev/fd1`.

use crate::{
    SYS_CLOSE, SYS_LSEEK, SYS_OPEN, SYS_READ, SYS_WRITE, TrapFrame16, flat_read_u16, os_syscall3,
};

const O_RDWR: u32 = 2;

const DISK_OK: u8 = 0x00;
const DISK_ERR_INVALID: u8 = 0x01;
const DISK_ERR_SECTOR_NOT_FOUND: u8 = 0x04;
const DISK_ERR_CHANGED: u8 = 0x06;
const DISK_ERR_NOT_READY: u8 = 0x80;

static mut FLOPPY_LAST_STATUS: [u8; 2] = [0, 0];

fn open_floppy(drive: usize) -> Option<u32> {
    let path: &[u8] = if drive == 0 { b"/dev/fd0" } else { b"/dev/fd1" };
    let rc = os_syscall3(SYS_OPEN, path.as_ptr() as u32, path.len() as u32, O_RDWR);
    if rc >= 0 { Some(rc as u32) } else { None }
}

fn close_floppy(fd: u32) {
    let _ = os_syscall3(SYS_CLOSE, fd, 0, 0);
}

struct FloppyGeom {
    cylinders: u16,
    heads: u8,
    spt: u8,
    drive_type: u8,
    present: bool,
    total_sectors: u32,
}

fn query_geom(fd: u32) -> FloppyGeom {
    let mut buf = [0u8; 16];
    let rc = os_syscall3(SYS_READ, fd, buf.as_mut_ptr() as u32, 16);
    if rc != 16 {
        return FloppyGeom {
            cylinders: 80,
            heads: 2,
            spt: 18,
            drive_type: 4,
            present: false,
            total_sectors: 0,
        };
    }
    FloppyGeom {
        cylinders: u16::from_le_bytes([buf[0], buf[1]]),
        heads: buf[2],
        spt: buf[3],
        drive_type: buf[4],
        present: buf[5] != 0,
        total_sectors: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
    }
}

pub(crate) fn int13(frame: &mut TrapFrame16) {
    let ah = ((frame.eax >> 8) & 0xFF) as u8;
    let dl = (frame.edx & 0xFF) as u8;
    if dl < 0x80 {
        floppy_int13(frame, ah, dl);
        return;
    }
    // Hard drives: minimal fixed answers DOS-era probes expect.
    match ah {
        0x00 => {
            frame.eax &= !0xFF00;
            frame.flags &= !1;
        }
        0x08 => {
            frame.eax &= !0xFF00;
            frame.ebx &= !0xFF;
            frame.ecx = (frame.ecx & !0xFFFF) | ((32 << 8) | 63);
            frame.edx = (frame.edx & !0xFFFF) | ((1 << 8) | 1);
            frame.flags &= !1;
        }
        0x15 => {
            frame.eax = (frame.eax & !0xFF00) | (0x03 << 8);
            frame.flags &= !1;
        }
        _ => {
            frame.eax = (frame.eax & !0xFF00) | (u32::from(DISK_ERR_NOT_READY) << 8);
            frame.flags |= 1;
        }
    }
}

fn floppy_int13(frame: &mut TrapFrame16, ah: u8, dl: u8) {
    if dl >= 2 {
        let status = if ah == 0x08 { DISK_ERR_INVALID } else { DISK_ERR_NOT_READY };
        if ah == 0x08 {
            frame.ebx &= !0xFF;
            frame.ecx &= !0xFFFF;
            frame.edx &= !0xFFFF;
        }
        frame.eax = (frame.eax & !0xFF00) | (u32::from(status) << 8);
        frame.flags |= 1;
        return;
    }

    let drive = dl as usize;
    let mut status = DISK_OK;

    match ah {
        0x00 | 0x0D => unsafe {
            FLOPPY_LAST_STATUS[drive] = 0;
        },
        0x01 => {
            let last = unsafe {
                let v = FLOPPY_LAST_STATUS[drive];
                FLOPPY_LAST_STATUS[drive] = 0;
                v
            };
            frame.eax = (frame.eax & !0xFF) | u32::from(last);
            if last != 0 {
                frame.flags |= 1;
            } else {
                frame.flags &= !1;
            }
            return;
        }
        0x02..=0x04 => {
            let Some(fd) = open_floppy(drive) else {
                status = DISK_ERR_NOT_READY;
                finish_floppy(frame, drive, status);
                return;
            };
            let g = query_geom(fd);
            if !g.present {
                status = DISK_ERR_NOT_READY;
            } else {
                let count = (frame.eax & 0xFF) as u32;
                let cl = (frame.ecx & 0xFF) as u8;
                let cylinder = ((frame.ecx >> 8) & 0xFF) | ((u32::from(cl) & 0xC0) << 2);
                let sector = u32::from(cl & 0x3F);
                let head = (frame.edx >> 8) & 0xFF;
                if count == 0 || sector == 0 {
                    status = DISK_ERR_INVALID;
                } else if sector > u32::from(g.spt)
                    || head >= u32::from(g.heads)
                    || cylinder >= u32::from(g.cylinders)
                {
                    status = DISK_ERR_SECTOR_NOT_FOUND;
                } else {
                    let lba = (cylinder * u32::from(g.heads) + head) * u32::from(g.spt) + sector - 1;
                    if lba + count > g.total_sectors {
                        status = DISK_ERR_SECTOR_NOT_FOUND;
                    } else if ah != 0x04 {
                        let addr = ((frame.es as u32) << 4).wrapping_add(frame.ebx & 0xFFFF);
                        let _ = os_syscall3(SYS_LSEEK, fd, lba * 512, 0);
                        let bytes = count * 512;
                        let rc = if ah == 0x02 {
                            os_syscall3(SYS_READ, fd, addr, bytes)
                        } else {
                            os_syscall3(SYS_WRITE, fd, addr, bytes)
                        };
                        let done_sectors = if rc >= 0 { (rc as u32) / 512 } else { 0 };
                        if done_sectors < count {
                            status = DISK_ERR_SECTOR_NOT_FOUND;
                            frame.eax = (frame.eax & !0xFF) | (done_sectors & 0xFF);
                        }
                    }
                }
            }
            close_floppy(fd);
        }
        0x08 => {
            let g = if let Some(fd) = open_floppy(drive) {
                let geom = query_geom(fd);
                close_floppy(fd);
                geom
            } else {
                FloppyGeom {
                    cylinders: 80,
                    heads: 2,
                    spt: 18,
                    drive_type: 4,
                    present: false,
                    total_sectors: 0,
                }
            };
            let max_cyl = u32::from(g.cylinders.saturating_sub(1));
            frame.ebx = (frame.ebx & !0xFF) | u32::from(g.drive_type);
            frame.ecx = (frame.ecx & !0xFFFF)
                | ((max_cyl & 0xFF) << 8)
                | ((max_cyl >> 8) << 6)
                | u32::from(g.spt);
            frame.edx = (frame.edx & !0xFFFF) | ((u32::from(g.heads.saturating_sub(1))) << 8) | 2;
            // ES:DI -> DDPT (pointed at by IVT 1Eh).
            let ddpt_off = unsafe { flat_read_u16(0x1E * 4) };
            let ddpt_seg = unsafe { flat_read_u16(0x1E * 4 + 2) };
            frame.es = ddpt_seg;
            frame.edi = (frame.edi & !0xFFFF) | u32::from(ddpt_off);
        }
        0x15 => {
            frame.eax = (frame.eax & !0xFF00) | (0x02 << 8);
            frame.flags &= !1;
            return;
        }
        0x16 => {
            if let Some(fd) = open_floppy(drive) {
                let mut changed = [0u8; 1];
                if os_syscall3(SYS_READ, fd, changed.as_mut_ptr() as u32, 1) == 1 && changed[0] != 0
                {
                    status = DISK_ERR_CHANGED;
                }
                close_floppy(fd);
            }
        }
        _ => status = DISK_ERR_INVALID,
    }

    finish_floppy(frame, drive, status);
}

fn finish_floppy(frame: &mut TrapFrame16, drive: usize, status: u8) {
    unsafe {
        FLOPPY_LAST_STATUS[drive] = status;
    }
    frame.eax = (frame.eax & !0xFF00) | (u32::from(status) << 8);
    if status == DISK_OK {
        frame.flags &= !1;
    } else {
        frame.flags |= 1;
    }
}
