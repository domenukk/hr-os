/* Linker script for AArch64 HR-OS kernel targeting Android AVF / crosvm / pKVM.
 *
 * crosvm places guest DRAM at 0x8000_0000 (launched with 2016 MiB default -> 0x8000_0000..0xFE00_0000).
 * Reserves 0x8000_0000..0x8220_0000 for translated MEM_* kernel tables (0x8080_0000..0x81A0_0000);
 * the 16 MiB linear BGRX framebuffer sits at 0x8F00_0000..0x9000_0000 above kernel BSS (<= 0x8800_0000).
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R-X */
    rodata PT_LOAD FLAGS(4); /* R-- */
    data   PT_LOAD FLAGS(6); /* RW- */
}

SECTIONS
{
    . = 0x82200000;

    __image_start = .;
    __text_start = .;
    .text : ALIGN(4K)
    {
        KEEP(*(.text.boot_hdr))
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

    . = ALIGN(16);
    __image_file_end = .;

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

    __image_size = __bss_end - __image_start;
}

ASSERT(_stack_top <= 0x88000000, "AVF kernel pre-BSS W^X image must fit within 0x80000000..0x88000000 L3 window");
ASSERT(__bss_end <= 0x88000000, "AVF kernel BSS must remain below the 0x88000000..0x90000000 kernel/FB window");
