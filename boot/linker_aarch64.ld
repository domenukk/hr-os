/* Linker script for aarch64 HR-OS kernel (QEMU virt machine) */
/* Reserves 0x40000000..0x42200000 for translated MEM_* tables (0x40800000..0x41A00000) */
/* and the 800x600x32 ramfb framebuffer (0x42000000..0x42200000). */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R-X */
    rodata PT_LOAD FLAGS(4); /* R-- */
    data   PT_LOAD FLAGS(6); /* RW- */
}

SECTIONS
{
    . = 0x42200000;

    __text_start = .;
    .text : ALIGN(4K)
    {
        *(.text .text.*)
        . = ALIGN(4K);
    } :text
    __text_end = .;

    . = ALIGN(4K);
    __rodata_start = .;
    .rodata : ALIGN(4K)
    {
        *(.rodata .rodata.*)
        *(.gcc_except_table .gcc_except_table.*)
        *(.eh_frame .eh_frame.*)
        . = ALIGN(8);
        __init_array_start = .;
        KEEP(*(.init_array .init_array.* .ctors .ctors.*))
        __init_array_end = .;
        . = ALIGN(4K);
    } :rodata
    __rodata_end = .;

    . = ALIGN(4K);
    __data_start = .;
    .data : ALIGN(4K)
    {
        *(.data .data.*)
        *(.got .got.*)
        . = ALIGN(4K);
    } :data

    .tdata : ALIGN(4K)
    {
        __tdata_start = .;
        *(.tdata .tdata.*)
        __tdata_end = .;
    } :data

    .tbss (NOLOAD) : ALIGN(8)
    {
        __tbss_start = .;
        *(.tbss .tbss.*)
        __tbss_end = .;
    } :data

    __tls_size = (__tdata_end - __tdata_start) + (__tbss_end - __tbss_start);

    .mmu_tables (NOLOAD) : ALIGN(4K)
    {
        __mmu_tables_start = .;
        *(.mmu_tables)
        . = ALIGN(4K);
        __mmu_tables_end = .;
    } :data

    .stack (NOLOAD) : ALIGN(4K)
    {
        _stack_guard = .;
        . += 4K;
        . = ALIGN(16);
        _stack_bottom = .;
        . += 256K;
        . = ALIGN(16);
        _stack_top = .;
    } :data

    .bss (NOLOAD) : ALIGN(4K)
    {
        __bss_start = .;
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(16);
        __bss_end = .;
    } :data
}

ASSERT(_stack_top <= 0x48000000, "Kernel pre-BSS W^X image must fit within 0x40000000..0x48000000 L3 window");
