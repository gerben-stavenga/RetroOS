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
#define BDA_KB_FLAGS2_OFF   0x0018u
#define BDA_KB_HEAD_OFF     0x001Au
#define BDA_KB_TAIL_OFF     0x001Cu
#define BDA_KB_RING_FIRST   0x001Eu
#define BDA_KB_RING_END     0x003Eu
#define BDA_MOTOR_STAT_OFF  0x003Fu
#define BDA_MOTOR_TO_OFF    0x0040u
#define BDA_TICK_COUNT_OFF  0x006Cu
#define BDA_KB_FLAGS3_OFF   0x0096u

#define ROM_VEC_OFF         0xFE70u
#define VEC_INT16_OFF       (ROM_VEC_OFF + 0x16u)
#define VEC_INT1A_OFF       (ROM_VEC_OFF + 0x1Au)

#define FLAGS_CF            0x0001u
#define FLAGS_ZF            0x0040u

static unsigned char bda_read_u8(unsigned short off) {
    return *(volatile unsigned char __far *)MK_FP(BDA_SEG, off);
}

static void bda_write_u8(unsigned short off, unsigned char val) {
    *(volatile unsigned char __far *)MK_FP(BDA_SEG, off) = val;
}

static unsigned short ivt_read_u16(unsigned short off) {
    return *(volatile unsigned short __far *)MK_FP(0x0000u, off);
}

static unsigned char rom_inb(unsigned short port);
#pragma aux rom_inb = "in al, dx" parm [dx] value [al];

static void rom_outb(unsigned short port, unsigned char val);
#pragma aux rom_outb = "out dx, al" parm [dx] [al];

static void rom_call_int1c(unsigned short caller_ds);
#pragma aux rom_call_int1c = \
    "push ds"                \
    "mov ds, ax"             \
    "int 1ch"                \
    "pop ds"                 \
    parm [ax] modify [ax bx cx dx si di es];

/* Call INT 15h AH=4Fh with AL=sc, CF=1. Returns (cf << 8) | new_al. */
static unsigned short rom_call_int15_4f(unsigned char sc, unsigned short caller_ds);
#pragma aux rom_call_int15_4f = \
    "push ds"                   \
    "mov ds, dx"                \
    "mov ah, 4fh"               \
    "stc"                       \
    "int 15h"                   \
    "pop ds"                    \
    "mov ah, 0"                 \
    "adc ah, 0"                 \
    parm [al] [dx] value [ax] modify [bx cx dx si di es];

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

/* Shared INT 33h Microsoft Mouse state in LowMem at 0000:0D30 (80 bytes,
 * matching dos_abi::SharedMouseState). Accessible natively in 16-bit VM86
 * with zero PM switches and zero kernel traps. */
#define LOWMEM_MOUSE_OFF 0x0D30u
#define BDA_VIDEO_MODE_OFF 0x0049u

typedef struct {
    short x;
    short y;
    short min_x;
    short max_x;
    short min_y;
    short max_y;
    long accum_dx;
    long accum_dy;
    unsigned short press_count[3];
    unsigned short release_count[3];
    short last_press_x[3];
    short last_press_y[3];
    short last_release_x[3];
    short last_release_y[3];
    unsigned long cb_off;
    unsigned short cb_mask;
    unsigned short cb_seg;
    unsigned short pending_cond;
    short last_dx;
    short last_dy;
    unsigned short drawn_at;
    unsigned char buttons;
    signed char show_count;
    unsigned char saved_attr;
    unsigned char cb_is_pm;
    unsigned char initialized;
    unsigned char _pad[3];
} SharedMouseState;

static void mouse_reset_struct(volatile SharedMouseState __far *m) {
    unsigned char i;
    m->x = 0; m->y = 0;
    m->min_x = 0; m->max_x = 639;
    m->min_y = 0; m->max_y = 199;
    m->accum_dx = 0; m->accum_dy = 0;
    for (i = 0; i < 3; i++) {
        m->press_count[i] = 0; m->release_count[i] = 0;
        m->last_press_x[i] = 0; m->last_press_y[i] = 0;
        m->last_release_x[i] = 0; m->last_release_y[i] = 0;
    }
    m->cb_off = 0; m->cb_mask = 0; m->cb_seg = 0;
    m->pending_cond = 0; m->last_dx = 0; m->last_dy = 0;
    m->drawn_at = 0xFFFFu;
    m->buttons = 0; m->show_count = 1; m->saved_attr = 0;
    m->cb_is_pm = 0; m->initialized = 1;
}

static void mouse_erase_cursor(volatile SharedMouseState __far *m) {
    if (m->drawn_at != 0xFFFFu) {
        volatile unsigned char __far *cell =
            (volatile unsigned char __far *)MK_FP(0xB800u, (unsigned short)(m->drawn_at * 2u + 1u));
        *cell = m->saved_attr;
        m->drawn_at = 0xFFFFu;
    }
}

static void mouse_render_if_visible(volatile SharedMouseState __far *m) {
    unsigned char mode;
    short col, row;
    unsigned short off;
    volatile unsigned char __far *cell;
    if (m->show_count > 0) return;
    mode = bda_read_u8(BDA_VIDEO_MODE_OFF);
    if (mode > 3u && mode != 7u) {
        m->drawn_at = 0xFFFFu;
        return;
    }
    col = m->x >> 3;
    row = m->y >> 3;
    if (col < 0 || col >= 80 || row < 0 || row >= 25) return;
    off = (unsigned short)(row * 80 + col);
    if (m->drawn_at == off) return;
    mouse_erase_cursor(m);
    cell = (volatile unsigned char __far *)MK_FP(0xB800u, (unsigned short)(off * 2u + 1u));
    m->saved_attr = *cell;
    *cell = (unsigned char)(m->saved_attr ^ 0x77u);
    m->drawn_at = off;
}

static short clamp_i16(short v, short lo, short hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* INT 33h: Microsoft Mouse Driver API (100% guest-local in VM86). */
void __interrupt __far bios_int33(union INTPACK r) {
    volatile SharedMouseState __far *m =
        (volatile SharedMouseState __far *)MK_FP(0, LOWMEM_MOUSE_OFF);
    unsigned short ax = r.w.ax;
    if (m->initialized == 0u) {
        mouse_reset_struct(m);
    }
    switch (ax) {
    case 0x0000u:
        mouse_erase_cursor(m);
        mouse_reset_struct(m);
        r.w.ax = 0xFFFFu;
        r.w.bx = 2u;
        break;
    case 0x0001u:
        if (m->show_count > -127) m->show_count--;
        mouse_render_if_visible(m);
        break;
    case 0x0002u:
        if (m->show_count <= 0) mouse_erase_cursor(m);
        if (m->show_count < 127) m->show_count++;
        break;
    case 0x0003u:
        r.w.bx = m->buttons;
        r.w.cx = (unsigned short)m->x;
        r.w.dx = (unsigned short)m->y;
        break;
    case 0x0004u:
        m->x = clamp_i16((short)r.w.cx, m->min_x, m->max_x);
        m->y = clamp_i16((short)r.w.dx, m->min_y, m->max_y);
        mouse_render_if_visible(m);
        break;
    case 0x0005u:
    case 0x0006u: {
        unsigned short btn = r.w.bx;
        r.w.ax = m->buttons;
        if (btn < 3u && ax == 0x0005u) {
            r.w.bx = m->press_count[btn];
            m->press_count[btn] = 0u;
            r.w.cx = (unsigned short)m->last_press_x[btn];
            r.w.dx = (unsigned short)m->last_press_y[btn];
        } else if (btn < 3u) {
            r.w.bx = m->release_count[btn];
            m->release_count[btn] = 0u;
            r.w.cx = (unsigned short)m->last_release_x[btn];
            r.w.dx = (unsigned short)m->last_release_y[btn];
        } else {
            r.w.bx = 0u;
            r.w.cx = (unsigned short)m->x;
            r.w.dx = (unsigned short)m->y;
        }
        break;
    }
    case 0x0007u: {
        short a = (short)r.w.cx;
        short b = (short)r.w.dx;
        m->min_x = (a < b) ? a : b;
        m->max_x = (a > b) ? a : b;
        m->x = clamp_i16(m->x, m->min_x, m->max_x);
        break;
    }
    case 0x0008u: {
        short a = (short)r.w.cx;
        short b = (short)r.w.dx;
        m->min_y = (a < b) ? a : b;
        m->max_y = (a > b) ? a : b;
        m->y = clamp_i16(m->y, m->min_y, m->max_y);
        break;
    }
    case 0x000Bu:
        r.w.cx = (unsigned short)(short)m->accum_dx;
        r.w.dx = (unsigned short)(short)m->accum_dy;
        m->accum_dx = 0;
        m->accum_dy = 0;
        break;
    case 0x000Cu:
        m->cb_mask = r.w.cx;
        m->cb_seg = r.w.es;
        m->cb_off = (unsigned long)r.w.dx;
        m->cb_is_pm = 0u;
        m->pending_cond = 0u;
        break;
    default:
        break;
    }
}

/* INT 08h: System timer IRQ0 (BDA tick count, diskette motor timeout, EOI, INT 1Ch). */
void __interrupt __far bios_int08(union INTPACK r) {
    unsigned long ticks;
    unsigned char motor;
    (void)r;

    ticks = bda_read_u32(BDA_TICK_COUNT_OFF);
    bda_write_u32(BDA_TICK_COUNT_OFF, ticks + 1ul);

    motor = bda_read_u8(BDA_MOTOR_TO_OFF);
    if (motor != 0u) {
        motor--;
        bda_write_u8(BDA_MOTOR_TO_OFF, motor);
        if (motor == 0u) {
            bda_write_u8(BDA_MOTOR_STAT_OFF, (unsigned char)(bda_read_u8(BDA_MOTOR_STAT_OFF) & 0xF0u));
        }
    }

    rom_outb(0x20u, 0x60u); /* Specific EOI: IRQ0 */

    if (ivt_read_u16(0x1Cu * 4u + 2u) != 0xF000u) {
        rom_call_int1c(r.w.ds);
    }
}

/* US Set-1 scancode tables (normal & shifted) for scancodes 0x00..0x39. */
static const unsigned char sc_normal[0x3A] = {
    0, 27, '1','2','3','4','5','6','7','8','9','0','-','=', 8, 9,
    'q','w','e','r','t','y','u','i','o','p','[',']', 13, 0,
    'a','s','d','f','g','h','j','k','l',';','\'','`', 0,'\\',
    'z','x','c','v','b','n','m',',','.','/', 0,'*', 0,' '
};

static const unsigned char sc_shift[0x3A] = {
    0, 27, '!','@','#','$','%','^','&','*','(',')','_','+', 8, 0,
    'Q','W','E','R','T','Y','U','I','O','P','{','}', 13, 0,
    'A','S','D','F','G','H','J','K','L',':','"','~', 0,'|',
    'Z','X','C','V','B','N','M','<','>','?', 0,'*', 0,' '
};

static const unsigned char sc_numpad[13] = {
    '7','8','9','-','4','5','6','+','1','2','3','0','.'
};

/* INT 09h: Keyboard IRQ1 (port 0x60 -> INT 15h/4Fh -> BDA flags + ring -> EOI). */
void __interrupt __far bios_int09(union INTPACK r) {
    unsigned char sc, base, pressed, e0, f1, f2, f3;
    unsigned char shift, ctrl, alt, caps, num, ascii;
    unsigned short word, tail, next, head;
    (void)r;

    sc = rom_inb(0x60u);

    /* Offer every scancode to INT 15h AH=4Fh hook if installed. */
    if (ivt_read_u16(0x15u * 4u + 2u) != 0xF000u) {
        unsigned short res = rom_call_int15_4f(sc, r.w.ds);
        if ((res & 0x0100u) == 0u) {
            rom_outb(0x20u, 0x61u);
            return;
        }
        sc = (unsigned char)(res & 0xFFu);
    }

    f1 = bda_read_u8(BDA_KB_FLAGS_OFF);
    f2 = bda_read_u8(BDA_KB_FLAGS2_OFF);
    f3 = bda_read_u8(BDA_KB_FLAGS3_OFF);

    if (sc == 0xE0u) {
        bda_write_u8(BDA_KB_FLAGS3_OFF, (unsigned char)(f3 | 0x02u));
        rom_outb(0x20u, 0x61u);
        return;
    }
    if (sc == 0xE1u) {
        rom_outb(0x20u, 0x61u);
        return;
    }

    e0 = (unsigned char)((f3 & 0x02u) != 0u);
    f3 = (unsigned char)(f3 & ~0x02u);
    pressed = (unsigned char)((sc & 0x80u) == 0u);
    base = (unsigned char)(sc & 0x7Fu);

    /* Update modifier & lock state in BDA 40:17 / 40:18 / 40:96. */
    if (base == 0x36u && !e0) {
        if (pressed) f1 |= 0x01u; else f1 &= ~0x01u;
    } else if (base == 0x2Au && !e0) {
        if (pressed) f1 |= 0x02u; else f1 &= ~0x02u;
    } else if (base == 0x1Du) {
        if (e0) {
            if (pressed) f3 |= 0x04u; else f3 &= ~0x04u;
        } else {
            if (pressed) f2 |= 0x01u; else f2 &= ~0x01u;
        }
        if ((f2 & 0x01u) || (f3 & 0x04u)) f1 |= 0x04u; else f1 &= ~0x04u;
    } else if (base == 0x38u) {
        if (e0) {
            if (pressed) f3 |= 0x08u; else f3 &= ~0x08u;
        } else {
            if (pressed) f2 |= 0x02u; else f2 &= ~0x02u;
        }
        if ((f2 & 0x02u) || (f3 & 0x08u)) f1 |= 0x08u; else f1 &= ~0x08u;
    } else if (base == 0x46u && pressed && !e0) {
        f1 ^= 0x10u;
    } else if (base == 0x45u && pressed && !e0) {
        f1 ^= 0x20u;
    } else if (base == 0x3Au && pressed && !e0) {
        f1 ^= 0x40u;
    } else if (base == 0x52u && pressed) {
        f1 ^= 0x80u;
    }

    bda_write_u8(BDA_KB_FLAGS_OFF, f1);
    bda_write_u8(BDA_KB_FLAGS2_OFF, f2);
    bda_write_u8(BDA_KB_FLAGS3_OFF, f3);

    if (!pressed || base == 0x1Du || base == 0x2Au || base == 0x36u
        || base == 0x38u || base == 0x3Au || base == 0x45u || base == 0x46u) {
        rom_outb(0x20u, 0x61u);
        return;
    }

    shift = (unsigned char)((f1 & 0x03u) != 0u);
    ctrl  = (unsigned char)((f1 & 0x04u) != 0u);
    alt   = (unsigned char)((f1 & 0x08u) != 0u);
    num   = (unsigned char)((f1 & 0x20u) != 0u);
    caps  = (unsigned char)((f1 & 0x40u) != 0u);

    word = 0u;
    if (alt) {
        if (base >= 0x3Bu && base <= 0x44u) {
            word = (unsigned short)((unsigned short)(0x68u + (base - 0x3Bu)) << 8);
        } else if (base == 0x57u) {
            word = 0x8B00u;
        } else if (base == 0x58u) {
            word = 0x8C00u;
        } else if (e0) {
            if (base == 0x1Cu) word = 0xE00Du;
            else if (base == 0x35u) word = 0xE02Fu;
            else word = (unsigned short)(((unsigned short)base << 8) | 0xE0u);
        } else {
            word = (unsigned short)((unsigned short)base << 8);
        }
    } else if (e0) {
        if (base == 0x1Cu) word = ctrl ? 0xE00Au : 0xE00Du;
        else if (base == 0x35u) word = 0xE02Fu;
        else word = (unsigned short)(((unsigned short)base << 8) | 0xE0u);
    } else if (base < 0x3Au) {
        ascii = shift ? sc_shift[base] : sc_normal[base];
        if (caps && ascii >= 'a' && ascii <= 'z') ascii = (unsigned char)(ascii - 32u);
        else if (caps && ascii >= 'A' && ascii <= 'Z') ascii = (unsigned char)(ascii + 32u);
        if (ctrl) {
            if (ascii >= 'a' && ascii <= 'z') ascii = (unsigned char)(ascii - 'a' + 1u);
            else if (ascii >= 'A' && ascii <= 'Z') ascii = (unsigned char)(ascii - 'A' + 1u);
            else if (base == 0x1Cu) ascii = 10u;
            else if (base == 0x0Eu) ascii = 127u;
            else if (base == 0x1Au) ascii = 27u;
            else if (base == 0x2Bu) ascii = 28u;
            else if (base == 0x1Bu) ascii = 29u;
            else if (base == 0x07u) ascii = 30u;
            else if (base == 0x0Cu) ascii = 31u;
            else ascii = 0u;
        }
        word = (unsigned short)(((unsigned short)base << 8) | (unsigned short)ascii);
    } else if (base >= 0x47u && base <= 0x53u) {
        if (base == 0x4Au || base == 0x4Eu || (num && !shift)) {
            ascii = sc_numpad[base - 0x47u];
        } else {
            ascii = 0u;
        }
        word = (unsigned short)(((unsigned short)base << 8) | (unsigned short)ascii);
    } else if (base >= 0x3Bu && base <= 0x44u) {
        if (ctrl) word = (unsigned short)((unsigned short)(0x5Eu + (base - 0x3Bu)) << 8);
        else if (shift) word = (unsigned short)((unsigned short)(0x54u + (base - 0x3Bu)) << 8);
        else word = (unsigned short)((unsigned short)base << 8);
    } else if (base == 0x57u || base == 0x58u) {
        word = (unsigned short)((unsigned short)(base == 0x57u ? 0x85u : 0x86u) << 8);
    } else {
        word = (unsigned short)((unsigned short)base << 8);
    }

    if (word != 0u) {
        tail = bda_read_u16(BDA_KB_TAIL_OFF);
        next = (tail + 2u >= BDA_KB_RING_END) ? BDA_KB_RING_FIRST : (tail + 2u);
        head = bda_read_u16(BDA_KB_HEAD_OFF);
        if (next != head) {
            bda_write_u16(tail, word);
            bda_write_u16(BDA_KB_TAIL_OFF, next);
        }
    }

    rom_outb(0x20u, 0x61u); /* Specific EOI: IRQ1 */
}

/* Fixed entry-point header placed at offset 0x0000 of bios_rm.bin so the
 * kernel can read exact handler offsets without hardcoding addresses.
 * Each entry stores a far pointer (off, seg); pack_bios_rom.py converts
 * them into flat 0xF000-relative 16-bit offsets in the final BIOS.ROM. */
typedef struct {
    unsigned short magic;
    unsigned short count;
    void __far *entries[8];
} BiosRomHeader;

#pragma data_seg("ROMHDR", "ROMHDR")
const BiosRomHeader bios_rom_header = {
    0xB105u,
    8u,
    {
        (void __far *)bios_int11,
        (void __far *)bios_int12,
        (void __far *)bios_int16,
        (void __far *)bios_int1a,
        (void __far *)dos_int21_conin,
        (void __far *)bios_int33,
        (void __far *)bios_int08,
        (void __far *)bios_int09,
    },
};
#pragma data_seg()
