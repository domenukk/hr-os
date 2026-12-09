ENTRY(_start)

SECTIONS
{
    /* Multiboot 1 entry stub & initial 4 GiB identity page tables below 8 MiB */
    . = 1M;
    __boot_text_start = .;

    .boot_text : ALIGN(4K)
    {
        KEEP(*(.multiboot))
        *boot.o(.text .text.*)
    }

    . = ALIGN(4K);
    __boot_text_end = .;
    __boot_data_start = .;

    .boot_rodata : ALIGN(4K)
    {
        *boot.o(.rodata .rodata.* .data .data.*)
    }

    .boot_bss : ALIGN(4K)
    {
        *boot.o(.bss .bss.* COMMON)
    }

    . = ALIGN(4K);
    __boot_data_end = .;

    /* Reserve [8 MiB .. 26 MiB) untouched in physical RAM for HR-OS microkernel
     * tables (KERNEL_TABLE_WINDOW_START..KERNEL_TABLE_WINDOW_END), per-process
     * 32 KiB Ring-0 stacks, PCI/IOMMU state, and Intel E1000 RX/TX DMA rings. */
    . = 26M;
    __text_start = .;

    .text : ALIGN(4K)
    {
        *(.text .text.*)
    }

    . = ALIGN(4K);
    __text_end = .;
    __rodata_start = .;

    .rodata : ALIGN(4K)
    {
        *(.rodata .rodata.*)
        *(.gcc_except_table .gcc_except_table.*)
        *(.eh_frame .eh_frame.*)
        *(.eh_frame_hdr)
    }

    . = ALIGN(4K);
    __rodata_end = .;
    __data_start = .;

    /* Keep .init_array and .stapsdt.base inside writable .data so .rodata remains strictly R--. */
    .data : ALIGN(4K)
    {
        . = ALIGN(8);
        __init_array_start = .;
        KEEP(*(.init_array .init_array.* .ctors .ctors.*))
        __init_array_end = .;
        *(.data .data.*)
        *(.stapsdt.base)
    }

    .got : ALIGN(4K)
    {
        *(.got .got.*)
    }

    /* TLS (Thread-Local Storage) template area.
     * .tdata = initialized TLS data (copied to each thread's TLS block)
     * .tbss  = zero-initialized TLS data
     * The TLS block is accessed via negative offsets from the FS base:
     *   FS:0 points to the TCB (Thread Control Block) at the END of the TLS block.
     *   TLS variables are at FS:-offset.
     */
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

    /* Total TLS size = tdata + tbss */
    __tls_size = (__tdata_end - __tdata_start) + (__tbss_end - __tbss_start);

    .bss : ALIGN(4K)
    {
        *(COMMON)
        *(.bss .bss.*)
    }

    /DISCARD/ :
    {
        *(.sframe .sframe.*)
        *(.comment)
        *(.note .note.*)
    }

    _end = .;
}
ASSERT(__boot_data_end <= 8M, "Boot stub and initial page tables exceed 8 MiB window")
