ENTRY(linux_syscall64_entry)

PHDRS {
    text    PT_LOAD    FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X (single PT_LOAD for glibc setup_vdso) */
    dynamic PT_DYNAMIC FLAGS(4);               /* PF_R */
}

SECTIONS {
    . = SIZEOF_HEADERS;

    .hash          : { *(.hash) }          :text
    .dynsym        : { *(.dynsym) }        :text
    .dynstr        : { *(.dynstr) }        :text
    .gnu.version   : { *(.gnu.version) }   :text
    .gnu.version_d : { *(.gnu.version_d) } :text
    .dynamic       : { *(.dynamic) }       :text :dynamic

    .text : ALIGN(16) {
        *(.text .text.*)
    } :text

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(4096);
    __linux_rw_start = .;

    .data : ALIGN(16) {
        *(.data .data.*)
    } :text

    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __linux_rt_stack_bottom = .;
        . += 16384;
        __linux_rt_stack_top = .;
    } :text

    . = ALIGN(4096);
    __linux_image_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note*)
        *(.comment*)
        *(.rela.*)
    }
}
