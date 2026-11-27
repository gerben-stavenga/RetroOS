/* Real-mode BIOS ROM handlers for RetroOS (segment 0xF000, offset 0x0000).
 *
 * Compiled with Open Watcom 16-bit C (`wcc -ms -2 -os -s -zl -zu -bt=dos`)
 * and linked as a flat binary (`wlink format raw bin`) mapped read-only at
 * 0xF0000. Must contain NO writable static/global state (all state lives on
 * the guest stack or in the BDA at 0040:0000).
 *
 * Slow or blocking subfunctions fall back to the shared 1-byte `0xCC` trap
 * table at F000:FE70+vector via `rom_trap_call`, preserving exact kernel
 * semantics while keeping hot BIOS queries 100% guest-local in VM86.
 */

#include <dos.h>

#define BDA_SEG             0x0040u
#define BDA_EQUIPMENT_OFF   0x0010u
#define BDA_MEM_SIZE_OFF    0x0013u
#define BDA_KB_FLAGS_OFF    0x0017u
#define BDA_KB_HEAD_OFF     0x001Au
#define BDA_KB_TAIL_OFF     0x001Cu
#define BDA_KB_RING_FIRST   0x001Eu
#define BDA_KB_RING_END     0x003Eu
#define BDA_TICK_COUNT_OFF  0x006Cu

#define ROM_VEC_OFF         0xFE70u
#define VEC_INT16_OFF       (ROM_VEC_OFF + 0x16u)
#define VEC_INT1A_OFF       (ROM_VEC_OFF + 0x1Au)

#define FLAGS_CF            0x0001u
#define FLAGS_ZF            0x0040u

static unsigned char bda_read_u8(unsigned short off) {
    return *(volatile unsigned char __far *)MK_FP(BDA_SEG, off);
}

static unsigned short bda_read_u16(unsigned short off) {
    return *(volatile unsigned short __far *)MK_FP(BDA_SEG, off);
}

static void bda_write_u16(unsigned short off, unsigned short val) {
    *(volatile unsigned short __far *)MK_FP(BDA_SEG, off) = val;
}

static unsigned long bda_read_u32(unsigned short off) {
    return *(volatile unsigned long __far *)MK_FP(BDA_SEG, off);
}

static void bda_write_u32(unsigned short off, unsigned long val) {
    *(volatile unsigned long __far *)MK_FP(BDA_SEG, off) = val;
}

typedef struct {
    unsigned short ax;
    unsigned short cx;
    unsigned short dx;
    unsigned short flags;
} TrapRegs;

/* Call F000:slot_off (`0xCC` trap) with an IRET frame (`pushf; push cs; call si`).
 * The kernel's `bios::dispatch` handles the slow/blocking path and `vm86_iret`s
 * right back here with updated AX/CX/DX/FLAGS. */
static void rom_trap_call(unsigned short slot_off, TrapRegs __far *tr);
#pragma aux rom_trap_call = \
    "mov ax, es:[di]"       \
    "mov cx, es:[di+2]"     \
    "mov dx, es:[di+4]"     \
    "pushf"                 \
    "push cs"               \
    "call si"               \
    "pushf"                 \
    "pop si"                \
    "mov es:[di], ax"       \
    "mov es:[di+2], cx"     \
    "mov es:[di+4], dx"     \
    "mov es:[di+6], si"     \
    parm [si] [es di]       \
    modify [ax cx dx si];

/* Fold an enhanced 101-key keystroke for conventional INT 16h AH=00h/01h. */
static unsigned short conventional_key(unsigned short word) {
    unsigned char scan = (unsigned char)(word >> 8);
    unsigned char ascii = (unsigned char)(word & 0xFFu);
    if (scan == 0xE0u && ascii == 0x0Du) return 0x1C0Du;
    if (scan == 0xE0u && ascii == 0x2Fu) return 0x352Fu;
    if (ascii == 0xE0u && scan != 0u) return word & 0xFF00u;
    return word;
}

/* INT 11h: Equipment list word from BDA 40:10. */
void __interrupt __far bios_int11(union INTPACK r) {
    r.w.ax = bda_read_u16(BDA_EQUIPMENT_OFF);
}

/* INT 12h: Conventional memory size in KiB from BDA 40:13. */
void __interrupt __far bios_int12(union INTPACK r) {
    r.w.ax = bda_read_u16(BDA_MEM_SIZE_OFF);
}

/* INT 16h: Keyboard services (status peek, shift flags, non-empty read in ROM;
 * blocking empty read and uncommon subfunctions fall back to kernel trap). */
void __interrupt __far bios_int16(union INTPACK r) {
    unsigned char ah = r.h.ah;
    unsigned short head, tail, key, next;
    TrapRegs tr;

    if (ah == 0x01u || ah == 0x11u) {
        head = bda_read_u16(BDA_KB_HEAD_OFF);
        tail = bda_read_u16(BDA_KB_TAIL_OFF);
        if (head == tail) {
            r.w.flags |= FLAGS_ZF;
        } else {
            r.w.flags &= ~FLAGS_ZF;
            key = bda_read_u16(head);
            r.w.ax = (ah == 0x01u) ? conventional_key(key) : key;
        }
        return;
    }

    if (ah == 0x02u || ah == 0x12u) {
        r.h.al = bda_read_u8(BDA_KB_FLAGS_OFF);
        return;
    }

    if (ah == 0x00u || ah == 0x10u) {
        head = bda_read_u16(BDA_KB_HEAD_OFF);
        tail = bda_read_u16(BDA_KB_TAIL_OFF);
        if (head != tail) {
            key = bda_read_u16(head);
            next = head + 2u;
            if (next >= BDA_KB_RING_END) next = BDA_KB_RING_FIRST;
            bda_write_u16(BDA_KB_HEAD_OFF, next);
            r.w.ax = (ah == 0x00u) ? conventional_key(key) : key;
            return;
        }
        /* Blocking empty read: fall back to kernel INT 16h slot. */
        tr.ax = r.w.ax;
        tr.cx = r.w.cx;
        tr.dx = r.w.dx;
        tr.flags = r.w.flags;
        rom_trap_call(VEC_INT16_OFF, &tr);
        r.w.ax = tr.ax;
        r.w.cx = tr.cx;
        r.w.dx = tr.dx;
        r.w.flags = (r.w.flags & ~(FLAGS_CF | FLAGS_ZF)) | (tr.flags & (FLAGS_CF | FLAGS_ZF));
    }
}

/* INT 1Ah: System timer ticks (AH=00h/01h in ROM; RTC AH=02h/04h via kernel). */
void __interrupt __far bios_int1a(union INTPACK r) {
    unsigned char ah = r.h.ah;
    unsigned long ticks;
    TrapRegs tr;

    if (ah == 0x00u) {
        ticks = bda_read_u32(BDA_TICK_COUNT_OFF);
        r.w.cx = (unsigned short)(ticks >> 16);
        r.w.dx = (unsigned short)(ticks & 0xFFFFu);
        r.h.al = 0u; /* no midnight rollover */
        return;
    }

    if (ah == 0x01u) {
        ticks = ((unsigned long)r.w.cx << 16) | (unsigned long)r.w.dx;
        bda_write_u32(BDA_TICK_COUNT_OFF, ticks);
        return;
    }

    tr.ax = r.w.ax;
    tr.cx = r.w.cx;
    tr.dx = r.w.dx;
    tr.flags = r.w.flags;
    rom_trap_call(VEC_INT1A_OFF, &tr);
    r.w.ax = tr.ax;
    r.w.cx = tr.cx;
    r.w.dx = tr.dx;
    r.w.flags = (r.w.flags & ~(FLAGS_CF | FLAGS_ZF)) | (tr.flags & (FLAGS_CF | FLAGS_ZF));
}

/* Fixed entry-point header placed at offset 0x0000 of bios_rm.bin so the
 * kernel can read exact handler offsets without hardcoding addresses. */
typedef struct {
    unsigned short magic;
    unsigned short int11_off;
    unsigned short int12_off;
    unsigned short int16_off;
    unsigned short int1a_off;
} BiosRomHeader;

#pragma data_seg("ROMHDR", "ROMHDR")
const BiosRomHeader bios_rom_header = {
    0xB105u,
    (unsigned short)bios_int11,
    (unsigned short)bios_int12,
    (unsigned short)bios_int16,
    (unsigned short)bios_int1a,
};
#pragma data_seg()
