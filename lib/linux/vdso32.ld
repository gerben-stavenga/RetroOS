ENTRY(linux_int80_entry)

PHDRS {
    text    PT_LOAD    FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X */
    data    PT_LOAD    FLAGS(6);               /* PF_R | PF_W */
}

SECTIONS {
    . = SIZEOF_HEADERS;

    . = ALIGN(4096);
    __linux32_vec_table = .;
    .vec_table : {
        *(.vec_table)
    } :text

    . = ALIGN(4096);
    .text : ALIGN(16) {
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(4096);
    __linux32_rw_start = .;

    .data : ALIGN(16) {
        *(.data .data.*)
    } :data

    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(4096);
    __linux32_image_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
        *(.rela.*)
        *(.rel.*)
    }
}
