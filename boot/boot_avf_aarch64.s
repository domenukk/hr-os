// AArch64 boot stub & EL1 Stage-1 W^X MMU initialization for Android AVF / crosvm / pKVM.
//
// Starts with a standard 64-byte Linux ARM64 `Image` header (`magic = "ARM\x64"`).
// Self-relocates from whatever DRAM offset crosvm chooses (e.g. 0x8080_0000) to the linked
// base `0x8220_0000`, preserves `x0` (FDT physical address), keeps VA `0x0000..0x1000`
// unmapped (NULL-dereference guard), and aliases physical `0x0000_0000` (8250 UART0 at `0x03F8`)
// at EL1-only Device-nGnRnE VA `0x3FFE_0000` (`0x3FFE_03F8`).

.section .text.boot_hdr, "ax"
.global _start
_start:
    b .Lboot_entry                      // code0: branch over 64-byte ARM64 Image header
    .word 0                             // code1
    .quad 0x02200000                    // text_offset (34 MiB above 0x8000_0000)
    .quad __image_size                  // image_size (includes .mmu_tables, .stack, .bss)
    .quad 0x0000000000000002            // flags: LE, 4K pages, fixed text_offset preferred
    .quad 0                             // res2
    .quad 0                             // res3
    .quad 0                             // res4
    .ascii "ARM\x64"                    // magic (offset 0x38)
    .word 0                             // res5

.section .text
.Lboot_entry:
    msr daifset, #0xf                   // Mask D, A, I, F
    mov x19, x0                         // Preserve FDT physical address across relocation & BSS clear

    // Drop from EL2 to EL1h if entered at EL2 (crosvm pKVM enters directly at EL1h)
    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne .L_el1_pre_reloc

    mrs x0, cnthctl_el2
    orr x0, x0, #3
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    mov x0, #0x33ff
    msr cptr_el2, x0
    mov x0, #(1 << 31)
    msr hcr_el2, x0
    mov x0, #0x3c5
    msr spsr_el2, x0
    adr x0, .L_el1_pre_reloc
    msr elr_el2, x0
    isb
    eret

.L_el1_pre_reloc:
    // Self-relocate initialized image bytes `[__image_start, __image_file_end)` to linked VA 0x8220_0000
    // if crosvm loaded us at a different offset (e.g. 0x8080_0000).
    adr x0, _start
    ldr x1, =__image_start
    cmp x0, x1
    b.eq .L_relocated

    ldr x2, =__image_file_end
    sub x3, x2, x1                      // byte count (16-byte aligned by linker script)
    cmp x0, x1
    b.hi .L_copy_fwd

    // src < dst: copy backwards so overlapping ranges are always safe
    add x4, x0, x3
    add x5, x1, x3
.L_copy_bwd:
    cmp x5, x1
    b.ls .L_reloc_sync
    ldp x6, x7, [x4, #-16]!
    stp x6, x7, [x5, #-16]!
    b .L_copy_bwd

.L_copy_fwd:
    mov x4, x0
    mov x5, x1
    add x8, x1, x3
.L_copy_fwd_loop:
    cmp x5, x8
    b.hs .L_reloc_sync
    ldp x6, x7, [x4], #16
    stp x6, x7, [x5], #16
    b .L_copy_fwd_loop

.L_reloc_sync:
    dsb ish
    ic ialluis
    dsb ish
    isb
    ldr x2, =.L_relocated
    br x2

.L_relocated:
    // Select SP_EL1, enable NEON/FP (CPACR_EL1.FPEN = 0b11), and load guarded stack
    msr spsel, #1
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    ldr x0, =_stack_top
    mov sp, x0

    // Zero .mmu_tables section before populating Stage-1 W^X descriptors
    ldr x0, =__mmu_tables_start
    ldr x1, =__mmu_tables_end
.L_zero_mmu:
    cmp x0, x1
    b.hs .L_zero_mmu_done
    stp xzr, xzr, [x0], #16
    b .L_zero_mmu
.L_zero_mmu_done:

    // L1 table (T0SZ=25 -> 39-bit VA, 512 GiB, 1 GiB/entry):
    //   L1[0]: 0x0000_0000..0x4000_0000 -> mmu_l2_dev (Device-nGnRnE, NULL unmapped, 0x3FFE_0000->PA 0x0)
    //   L1[1]: 0x4000_0000..0x8000_0000 -> unmapped (not DRAM on crosvm)
    //   L1[2]: 0x8000_0000..0xC000_0000 -> mmu_l2_ram1 (4K L3 W^X for 0..128 MiB + 2 MiB RW- XN blocks)
    //   L1[3]: 0xC000_0000..0x1_0000_0000 -> mmu_l2_ram2 (512 x 2 MiB Normal WB RW- XN blocks; covers 512 MiB buddy pool + FDT)
    ldr x2, =mmu_l1_table
    ldr x3, =mmu_l2_dev
    orr x4, x3, #0x3
    str x4, [x2, #0]

    ldr x3, =mmu_l2_ram1
    orr x4, x3, #0x3
    str x4, [x2, #16]

    ldr x3, =mmu_l2_ram2
    orr x4, x3, #0x3
    str x4, [x2, #24]

    ldr x5, =0x0060000000000705         // Block: PXN=1, UXN=1, AF=1, SH=ISH, AP=RW(EL1), AttrIdx=1 (WB)

    // Populate mmu_l2_dev[0] -> mmu_l3_dev0 (NULL 0x0..0x1000 unmapped; 0x1000..0x20_0000 Device)
    ldr x2, =mmu_l2_dev
    ldr x3, =mmu_l3_dev0
    orr x4, x3, #0x3
    str x4, [x2, #0]

    str xzr, [x3, #0]
    ldr x6, =0x0060000000000403         // Page: PXN=1, UXN=1, AF=1, SH=0, AP=RW(EL1), AttrIdx=0 (Device)
    mov x7, #1
.L_fill_l3_dev0:
    lsl x4, x7, #12
    orr x4, x4, x6
    str x4, [x3, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l3_dev0

    // Populate mmu_l2_dev[1..510]: 2 MiB Device-nGnRnE blocks
    ldr x6, =0x0060000000000401         // Block: PXN=1, UXN=1, AF=1, SH=0, AP=RW(EL1), AttrIdx=0 (Device)
    mov x7, #1
.L_fill_l2_dev:
    lsl x4, x7, #21
    orr x4, x4, x6
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #511
    b.lo .L_fill_l2_dev

    // Populate mmu_l2_dev[511] -> mmu_l3_dev_hi (0x3FE0_0000..0x4000_0000 Device-nGnRnE),
    // aliasing index 480 (VA 0x3FFE_0000) -> PA 0x0000_0000 so crosvm UART0 (0x03F8) is reachable
    // at VA 0x3FFE_03F8 while VA 0x0000..0x1000 stays strictly unmapped!
    ldr x3, =mmu_l3_dev_hi
    orr x4, x3, #0x3
    str x4, [x2, #(511 * 8)]

    ldr x6, =0x0060000000000403
    mov x8, #0x3FE00000
    mov x7, #0
.L_fill_l3_dev_hi:
    lsl x4, x7, #12
    add x4, x4, x8
    orr x4, x4, x6
    str x4, [x3, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l3_dev_hi
    // Slot 480 (0x3FE0_0000 + 480*4096 = 0x3FFE_0000) -> PA 0x0000_0000
    str x6, [x3, #(480 * 8)]

    // Populate mmu_l2_ram1: [0..63] -> 64 L3 tables (0x8000_0000..0x8800_0000),
    //                       [64..511] -> 2 MiB Normal WB RW- XN blocks (0x8800_0000..0xC000_0000)
    ldr x2, =mmu_l2_ram1
    ldr x3, =mmu_l3_ram1_low
    mov x7, #0
.L_fill_l2_ram1_l3:
    lsl x4, x7, #12
    add x4, x3, x4
    orr x4, x4, #0x3
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #64
    b.lo .L_fill_l2_ram1_l3

    mov x8, #0x80000000
.L_fill_l2_ram1_blocks:
    lsl x4, x7, #21
    add x4, x4, x8
    orr x4, x4, x5
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l2_ram1_blocks

    // Populate mmu_l2_ram2[0..511]: 512 x 2 MiB Normal WB RW- XN blocks (0xC000_0000..0x1_0000_0000)
    ldr x2, =mmu_l2_ram2
    mov x8, #0xC0000000
    mov x7, #0
.L_fill_l2_ram2_blocks:
    lsl x4, x7, #21
    add x4, x4, x8
    orr x4, x4, x5
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l2_ram2_blocks

    // Populate 32,768 4 KiB PTEs in mmu_l3_ram1_low (0x8000_0000..0x8800_0000) with exact W^X
    ldr x3, =mmu_l3_ram1_low
    mov x4, #0x80000000
    mov x8, #0x88000000
    ldr x10, =__text_start
    ldr x11, =__text_end
    ldr x12, =__rodata_start
    ldr x13, =__rodata_end
    ldr x14, =_stack_guard
    ldr x15, =0x0040000000000787        // Page R-X: UXN=1, PXN=0, AF=1, SH=ISH, AP=RO, AttrIdx=1
    ldr x16, =0x0060000000000787        // Page R--: UXN=1, PXN=1, AF=1, SH=ISH, AP=RO, AttrIdx=1
    ldr x17, =0x0060000000000707        // Page RW-: UXN=1, PXN=1, AF=1, SH=ISH, AP=RW, AttrIdx=1
.L_fill_l3_wx:
    cmp x4, x14
    b.ne .L_not_stack_guard
    mov x9, xzr
    b .L_store_l3_wx
.L_not_stack_guard:
    cmp x4, x10
    b.lo .L_check_rodata
    cmp x4, x11
    b.hs .L_check_rodata
    orr x9, x4, x15
    b .L_store_l3_wx
.L_check_rodata:
    cmp x4, x12
    b.lo .L_page_rw_xn
    cmp x4, x13
    b.hs .L_page_rw_xn
    orr x9, x4, x16
    b .L_store_l3_wx
.L_page_rw_xn:
    orr x9, x4, x17
.L_store_l3_wx:
    str x9, [x3], #8
    add x4, x4, #4096
    cmp x4, x8
    b.lo .L_fill_l3_wx

    // Program MAIR_EL1, TCR_EL1 (EPD1=0 split TTBR0/TTBR1), TTBR0_EL1, TTBR1_EL1,
    // invalidate TLBs, and enable SCTLR_EL1 (M|C|I|SA|SA0|WXN|UCI|UCT, SPAN=0)
    ldr x0, =0x000000000000FF00
    msr mair_el1, x0

    mrs x1, id_aa64mmfr0_el1
    and x1, x1, #0x7
    lsl x1, x1, #32
    ldr x0, =0x00000000B5193519         // EPD1=0 | TG1=4K | SH1=ISH | ORGN1/IRGN1=WBWA | T1SZ=25 | TG0=4K | SH0=ISH | ORGN0/IRGN0=WBWA | T0SZ=25
    orr x0, x0, x1
    msr tcr_el1, x0

    ldr x0, =mmu_l1_table
    msr ttbr0_el1, x0
    msr ttbr1_el1, x0

    dsb ishst
    tlbi vmalle1
    dsb ish
    isb

    mrs x0, sctlr_el1
    bic x0, x0, #(1 << 1)               // Clear A
    bic x0, x0, #(1 << 23)              // Clear SPAN so FEAT_PAN engages on EL1 entry
    // Enable UCI (26) | WXN (19) | UCT (15) | I (12) | SA0 (4) | SA (3) | C (2) | M (0)
    // so EL0t SpiderMonkey ARM64 JIT can execute CTR_EL0 + DC CVAU + IC IVAU icache sync.
    ldr x1, =((1 << 26) | (1 << 19) | (1 << 15) | (1 << 12) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 0))
    orr x0, x0, x1
    msr sctlr_el1, x0
    mov x0, #3                          // CNTKCTL_EL1: EL0VCTEN | EL0PCTEN
    msr cntkctl_el1, x0
    isb

    adrp x0, _vectors
    add  x0, x0, :lo12:_vectors
    msr  vbar_el1, x0
    isb

    // Zero .bss
    ldr x0, =__bss_start
    ldr x1, =__bss_end
.L_bss_64:
    add x2, x0, #64
    cmp x2, x1
    b.hi .L_bss_16
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    stp xzr, xzr, [x0], #16
    b .L_bss_64
.L_bss_16:
    cmp x0, x1
    b.hs .L_bss_done
    stp xzr, xzr, [x0], #16
    b .L_bss_16
.L_bss_done:

    msr tpidr_el0, xzr

    // Register Android AVF / crosvm platform flag & FDT physical address before hr_runtime_init
    mov x0, x19
    bl hr_aarch64_set_avf_boot_info

    bl hr_runtime_init
    bl __hr_main
    bl main

.hang:
    wfe
    b .hang

// Secondary PE (SMP AP) PSCI CPU_ON Entry (`x0` = &Aarch64ApBootCtx)
.global aarch64_ap_entry
aarch64_ap_entry:
    msr daifset, #0xf
    mov x19, x0

    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne .L_ap_el1_entry

    mrs x0, cnthctl_el2
    orr x0, x0, #3
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    mov x0, #0x33ff
    msr cptr_el2, x0
    mov x0, #(1 << 31)
    msr hcr_el2, x0
    mov x0, #0x3c5
    msr spsr_el2, x0
    adr x0, .L_ap_el1_entry
    msr elr_el2, x0
    isb
    eret

.L_ap_el1_entry:
    msr spsel, #1
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    ldr x20, [x19, #0]
    ldr x21, [x19, #8]
    mov sp, x21

    ldr x0, =0x000000000000FF00
    msr mair_el1, x0

    mrs x1, id_aa64mmfr0_el1
    and x1, x1, #0x7
    lsl x1, x1, #32
    ldr x0, =0x00000000B5193519
    orr x0, x0, x1
    msr tcr_el1, x0

    ldr x0, =mmu_l1_table
    msr ttbr0_el1, x0
    msr ttbr1_el1, x0

    dsb ishst
    tlbi vmalle1
    dsb ish
    isb

    mrs x0, sctlr_el1
    bic x0, x0, #(1 << 1)
    bic x0, x0, #(1 << 23)
    ldr x1, =((1 << 26) | (1 << 19) | (1 << 15) | (1 << 12) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 0))
    orr x0, x0, x1
    msr sctlr_el1, x0
    mov x0, #3
    msr cntkctl_el1, x0
    isb

    adrp x0, _vectors
    add  x0, x0, :lo12:_vectors
    msr  vbar_el1, x0
    isb

    msr tpidr_el0, xzr
    mov x0, x20
    bl hr_aarch64_ap_rust_entry
.L_ap_hang:
    wfe
    b .L_ap_hang

.section .mmu_tables, "aw", @nobits
    .balign 4096
.global mmu_l1_table
mmu_l1_table:
    .skip 4096
.global mmu_l2_dev
mmu_l2_dev:
    .skip 4096
.global mmu_l3_dev0
mmu_l3_dev0:
    .skip 4096
.global mmu_l3_dev_hi
mmu_l3_dev_hi:
    .skip 4096
.global mmu_l2_ram1
mmu_l2_ram1:
    .skip 4096
.global mmu_l2_ram2
mmu_l2_ram2:
    .skip 4096
.global mmu_l3_ram1_low
mmu_l3_ram1_low:
    .skip (64 * 4096)
