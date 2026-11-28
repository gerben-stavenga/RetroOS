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

/* Blocking DOS INT 21h console input (AH=01h/07h/08h/0Ah) in 16-bit VM86.
 * Calls IVT[0x16] directly so guest keyboard hooks are honored automatically. */
#define LOWMEM_PENDING_CHAR_OFF 0x0D0Eu

static unsigned short call_int16_read(void);
#pragma aux call_int16_read = \
    "xor ah, ah"              \
    "int 0x16"                \
    value [ax]                \
    modify [ax];

static void call_int21_putchar(unsigned char ch);
#pragma aux call_int21_putchar = \
    "mov ah, 0x02"               \
    "int 0x21"                   \
    parm [dl]                    \
    modify [ax];

static unsigned char read_dos_char(void) {
    volatile unsigned char __far *pend =
        (volatile unsigned char __far *)MK_FP(0, LOWMEM_PENDING_CHAR_OFF);
    unsigned char ch = *pend;
    unsigned short key;
    unsigned char ascii, scan;
    if (ch != 0u) {
        *pend = 0u;
        return ch;
    }
    key = call_int16_read();
    ascii = (unsigned char)(key & 0xFFu);
    scan = (unsigned char)(key >> 8);
    if (ascii == 0u && scan != 0u) {
        *pend = scan;
    }
    return ascii;
}

void __interrupt __far dos_int21_conin(union INTPACK r) {
    unsigned char ah = r.h.ah;
    if (ah == 0x01u || ah == 0x07u || ah == 0x08u) {
        unsigned char ch = read_dos_char();
        r.h.al = ch;
        if (ah == 0x01u && ch != 0u) {
            call_int21_putchar(ch);
        }
        return;
    }
    if (ah == 0x0Au) {
        unsigned char __far *buf = (unsigned char __far *)MK_FP(r.w.ds, r.w.dx);
        unsigned char max_chars = buf[0];
        unsigned char count = 0u;
        if (max_chars == 0u) {
            buf[1] = 0u;
            return;
        }
        for (;;) {
            unsigned char ch = read_dos_char();
            if (ch == 0x0Du) {
                buf[1] = count;
                buf[2u + count] = 0x0Du;
                call_int21_putchar(0x0Du);
                call_int21_putchar(0x0Au);
                return;
            }
            if (ch == 0x08u) {
                if (count > 0u) {
                    count--;
                    call_int21_putchar(0x08u);
                    call_int21_putchar(' ');
                    call_int21_putchar(0x08u);
                }
            } else if ((unsigned short)count + 1u < (unsigned short)max_chars) {
                buf[2u + count] = ch;
                count++;
                call_int21_putchar(ch);
            } else {
                call_int21_putchar(0x07u);
            }
        }
    }
}

/* Fixed entry-point header placed at offset 0x0000 of bios_rm.bin so the
 * kernel can read exact handler offsets without hardcoding addresses. */
typedef struct {
    unsigned short magic;
    unsigned short int11_off;
    unsigned short int12_off;
    unsigned short int16_off;
    unsigned short int1a_off;
    unsigned short int21_conin_off;
} BiosRomHeader;

#pragma data_seg("ROMHDR", "ROMHDR")
const BiosRomHeader bios_rom_header = {
    0xB105u,
    (unsigned short)bios_int11,
    (unsigned short)bios_int12,
    (unsigned short)bios_int16,
    (unsigned short)bios_int1a,
    (unsigned short)dos_int21_conin,
};
#pragma data_seg()
