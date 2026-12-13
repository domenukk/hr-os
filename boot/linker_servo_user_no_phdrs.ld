ENTRY(_servo_start)

SECTIONS
{
    . = 0x60000000;

    .text : ALIGN(4K)
    {
        *(.text .text.*)
    }

    . = ALIGN(4K);
    __rodata_start = .;

    .rodata : ALIGN(4K)
    {
        *(.rodata .rodata.*)
        *(.eh_frame .eh_frame.*)
        *(.eh_frame_hdr)
        *(.gcc_except_table .gcc_except_table.*)
        *(.stapsdt.base)
    }

    . = ALIGN(4K);
    __rodata_end = .;
    __data_start = .;

    /* Contiguous Full-RELRO block (`-z relro -z now`): TLS template, ctors, rel.ro, GOT */
    .tdata : ALIGN(4K)
    {
        __tdata_start = .;
        *(.tdata .tdata.*)
        __tdata_end = .;
    }

    .tbss : ALIGN(8)
    {
        __tbss_start = .;
        *(.tbss .tbss.*)
        __tbss_end = .;
    }

    __tls_size = (__tdata_end - __tdata_start) + (__tbss_end - __tbss_start);

    .init_array : ALIGN(8)
    {
        __init_array_start = .;
        KEEP(*(.init_array .init_array.* .ctors .ctors.*))
        __init_array_end = .;
    }

    .fini_array : ALIGN(8)
    {
        KEEP(*(.fini_array .fini_array.* .dtors .dtors.*))
    }

    .data.rel.ro : ALIGN(4K)
    {
        *(.data.rel.ro .data.rel.ro.*)
    }

    .got : ALIGN(4K)
    {
        *(.got .got.*)
    }

    .data : ALIGN(4K)
    {
        *(.data .data.*)
    }

    .bss : ALIGN(4K)
    {
        *(COMMON)
        *(.bss .bss.*)
        *(.bss.huge_arena)
    }

    /DISCARD/ :
    {
        *(.sframe .sframe.*)
        *(.comment)
        *(.note .note.*)
        *(.debug_*)
        *(.symtab)
        *(.strtab)
    }

    _end = .;
}
