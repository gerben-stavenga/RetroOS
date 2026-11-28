ENTRY(rm_retf16)

SECTIONS {
    . = 0xB800;
    .text.retf16 : {
        KEEP(*(.text.retf16))
    }
    . = 0xB804;
    .text.toggle_vm86 : {
        KEEP(*(.text.toggle_vm86))
    }
    . = 0xB808;
    .text.raw_pm_to_rm : {
        KEEP(*(.text.raw_pm_to_rm))
    }
    . = 0xB840;
    .text.raw_rm_to_pm : {
        KEEP(*(.text.raw_rm_to_pm))
    }
    . = 0xB880;
    .text.rm_call : {
        KEEP(*(.text.rm_call))
    }
    . = 0xB970;
    .text.vm86_xms : {
        KEEP(*(.text.vm86_xms))
    }
    . = 0xB978;
    .text.vm86_int67 : {
        KEEP(*(.text.vm86_int67))
    }
    . = 0xB980;
    .text.vm86_int21 : {
        KEEP(*(.text.vm86_int21))
    }
    . = 0xB988;
    .text.vm86_int2f : {
        KEEP(*(.text.vm86_int2f))
    }
    . = 0xB990;
    .text.from_dll : {
        KEEP(*(.text.from_dll))
    }
    .text.to_dll : {
        KEEP(*(.text.to_dll))
    }
    /DISCARD/ : {
        *(.comment*)
        *(.note*)
        *(.eh_frame*)
        *(.debug*)
        *(.bss .bss.*)
        *(.data .data.*)
        *(.rodata .rodata.*)
    }
}
