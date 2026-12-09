// AArch64 boot stub & EL1 Stage-1 W^X MMU initialization for HR-OS
// Targets QEMU -M virt (Device MMIO 0x00000000..0x40000000, Normal RAM 0x40000000..0x100000000)

.section .text
.global _start

_start:
    // 1. Mask all asynchronous exceptions (D, A, I, F)
    msr daifset, #0xf

    // 2. If booted at EL2, configure EL2 hypervisor controls and drop cleanly to EL1h
    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne .L_el1_entry

    mrs x0, cnthctl_el2
    orr x0, x0, #3                    // EL1PCTEN | EL1PCEN
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    mov x0, #0x33ff                   // RES1 bits, TFP (bit 10) = 0 (allow EL1 FP/SIMD)
    msr cptr_el2, x0
    mov x0, #(1 << 31)                // HCR_EL2.RW = 1 (EL1 is AArch64, Stage-2 off)
    msr hcr_el2, x0
    mov x0, #0x3c5                    // DAIF = 0b1111, M[3:0] = EL1h (SP_EL1)
    msr spsr_el2, x0
    adr x0, .L_el1_entry
    msr elr_el2, x0
    isb
    eret

.L_el1_entry:
    // 3. Select SP_EL1, enable NEON/FPU (CPACR_EL1.FPEN = 0b11), and load guarded stack
    msr spsel, #1
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    ldr x0, =_stack_top
    mov sp, x0

    // 4. Zero dedicated .mmu_tables section before populating Stage-1 W^X descriptors
    ldr x0, =__mmu_tables_start
    ldr x1, =__mmu_tables_end
.L_zero_mmu:
    cmp x0, x1
    b.hs .L_zero_mmu_done
    stp xzr, xzr, [x0], #16
    b .L_zero_mmu
.L_zero_mmu_done:

    // 5. Populate L1 table (T0SZ=25 -> 39-bit VA, 512 GiB, 1 GiB/entry)
    //    L1[0]: 0x0000_0000..0x4000_0000 -> mmu_l2_dev (Device-nGnRnE, NULL 0x0..0x1000 unmapped)
    //    L1[1]: 0x4000_0000..0x8000_0000 -> mmu_l2_ram1 (4K L3 W^X for 0..128MB + 2M RW- blocks)
    //    L1[2]: 0x8000_0000..0xC000_0000 -> 1 GiB Normal WB RW- XN block
    //    L1[3]: 0xC000_0000..0x1_0000_0000 -> 1 GiB Normal WB RW- XN block
    ldr x2, =mmu_l1_table
    ldr x3, =mmu_l2_dev
    orr x4, x3, #0x3
    str x4, [x2, #0]

    ldr x3, =mmu_l2_ram1
    orr x4, x3, #0x3
    str x4, [x2, #8]

    ldr x5, =0x0060000000000705       // Block: PXN=1, UXN=1, AF=1, SH=ISH, AP=RW, AttrIdx=1 (Normal WB)
    mov x4, #0x80000000
    orr x4, x4, x5
    str x4, [x2, #16]

    mov x4, #0xC0000000
    orr x4, x4, x5
    str x4, [x2, #24]

    // 6. Populate mmu_l2_dev + mmu_l3_dev0 (0x0000_0000..0x4000_0000 Device-nGnRnE RW- XN)
    ldr x2, =mmu_l2_dev
    ldr x3, =mmu_l3_dev0
    orr x4, x3, #0x3
    str x4, [x2, #0]

    // L3_dev0[0] = 0 (unmapped NULL page 0x0000..0x1000); L3_dev0[1..511] = 4 KiB Device-nGnRnE
    str xzr, [x3, #0]
    ldr x6, =0x0060000000000403       // Page: PXN=1, UXN=1, AF=1, SH=0, AP=RW, AttrIdx=0 (Device)
    mov x7, #1
.L_fill_l3_dev0:
    lsl x4, x7, #12
    orr x4, x4, x6
    str x4, [x3, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l3_dev0

    // L2_dev[1..511]: 2 MiB Device-nGnRnE blocks (covers GIC 0x0800_0000, UART 0x0900_0000, VirtIO, PCIe)
    ldr x6, =0x0060000000000401       // Block: PXN=1, UXN=1, AF=1, SH=0, AP=RW, AttrIdx=0 (Device)
    mov x7, #1
.L_fill_l2_dev:
    lsl x4, x7, #21
    orr x4, x4, x6
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l2_dev

    // 7. Populate mmu_l2_ram1: entries [0..63] -> 64 L3 tables (0x4000_0000..0x4800_0000),
    //    entries [64..511] -> 2 MiB Normal WB RW- XN blocks (0x4800_0000..0x8000_0000)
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

    mov x8, #0x40000000
.L_fill_l2_ram1_blocks:
    lsl x4, x7, #21
    add x4, x4, x8
    orr x4, x4, x5                    // x5 = Normal WB RW- XN 2 MiB block attributes
    str x4, [x2, x7, lsl #3]
    add x7, x7, #1
    cmp x7, #512
    b.lo .L_fill_l2_ram1_blocks

    // 8. Populate 32,768 4 KiB PTEs in mmu_l3_ram1_low (0x4000_0000..0x4800_0000) with exact W^X:
    //    - _stack_guard                   -> 0 (unmapped guard page)
    //    - [__text_start, __text_end)     -> Normal WB R-X (AP=RO, PXN=0, UXN=1)
    //    - [__rodata_start, __rodata_end) -> Normal WB R-- (AP=RO, PXN=1, UXN=1)
    //    - all other RAM pages            -> Normal WB RW- (AP=RW, PXN=1, UXN=1)
    ldr x3, =mmu_l3_ram1_low
    mov x4, #0x40000000
    mov x8, #0x48000000
    ldr x10, =__text_start
    ldr x11, =__text_end
    ldr x12, =__rodata_start
    ldr x13, =__rodata_end
    ldr x14, =_stack_guard
    ldr x15, =0x0040000000000787      // Page R-X: UXN=1, PXN=0, AF=1, SH=ISH, AP=RO, AttrIdx=1
    ldr x16, =0x0060000000000787      // Page R--: UXN=1, PXN=1, AF=1, SH=ISH, AP=RO, AttrIdx=1
    ldr x17, =0x0060000000000707      // Page RW-: UXN=1, PXN=1, AF=1, SH=ISH, AP=RW, AttrIdx=1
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

    // 9. Program MAIR_EL1, TCR_EL1 (EPD1=0 split TTBR0/TTBR1), TTBR0_EL1, TTBR1_EL1,
    //    invalidate TLBs, and enable SCTLR_EL1 (M|C|I|SA|SA0|WXN|UCI|UCT, SPAN=0)
    ldr x0, =0x000000000000FF00       // Attr0 = Device-nGnRnE (0x00), Attr1 = Normal WBWA (0xFF)
    msr mair_el1, x0

    mrs x1, id_aa64mmfr0_el1
    and x1, x1, #0x7
    lsl x1, x1, #32                   // TCR_EL1.IPS = CPU PARange
    ldr x0, =0x00000000B5193519       // EPD1=0 | TG1=4K | SH1=ISH | ORGN1/IRGN1=WBWA | T1SZ=25 | TG0=4K | SH0=ISH | ORGN0/IRGN0=WBWA | T0SZ=25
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
    bic x0, x0, #(1 << 1)             // Clear A (allow unaligned Normal WB accesses)
    bic x0, x0, #(1 << 23)            // Clear SPAN so PAN engages on EL1 trap entry when supported
    // Enable UCI (26) | WXN (19) | UCT (15) | I (12) | SA0 (4) | SA (3) | C (2) | M (0)
    ldr x1, =((1 << 26) | (1 << 19) | (1 << 15) | (1 << 12) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 0))
    orr x0, x0, x1
    msr sctlr_el1, x0
    mov x0, #3                        // CNTKCTL_EL1: EL0VCTEN | EL0PCTEN
    msr cntkctl_el1, x0
    isb

    // Install EL1 exception vector table immediately after MMU enable (keep DAIF masked until init)
    adrp x0, _vectors
    add  x0, x0, :lo12:_vectors
    msr  vbar_el1, x0
    isb

    // 10. Zero .bss (16-byte aligned bounds, cached Write-Back Normal memory)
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

    // 11. Run .init_array constructors and HR-Lang constant initializers before main
    bl hr_runtime_init
    bl __hr_main
    bl main

.hang:
    wfe
    b .hang

// ─── Secondary PE (SMP AP) PSCI CPU_ON Entry (`x0` = &Aarch64ApBootCtx) ─────
// Context layout: +0 = u64 cpu_idx, +8 = u64 stack_top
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

    ldr x20, [x19, #0]                // cpu_idx
    ldr x21, [x19, #8]                // stack_top (16-byte aligned)
    mov sp, x21

    ldr x0, =0x000000000000FF00
    msr mair_el1, x0

    mrs x1, id_aa64mmfr0_el1
    and x1, x1, #0x7
    lsl x1, x1, #32
    ldr x0, =0x00000000B5193519       // EPD1=0 split TTBR0/TTBR1 (4K, T0SZ=25, T1SZ=25)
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
    bic x0, x0, #(1 << 1)             // Clear A
    bic x0, x0, #(1 << 23)            // Clear SPAN (engage FEAT_PAN on EL1 entry)
    ldr x1, =((1 << 26) | (1 << 19) | (1 << 15) | (1 << 12) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 0))
    orr x0, x0, x1
    msr sctlr_el1, x0
    mov x0, #3                        // CNTKCTL_EL1: EL0VCTEN | EL0PCTEN
    msr cntkctl_el1, x0
    isb

    adrp x0, _vectors
    add  x0, x0, :lo12:_vectors
    msr  vbar_el1, x0
    isb

    msr tpidr_el0, xzr
    mov x0, x20                       // arg0 = cpu_idx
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
.global mmu_l2_ram1
mmu_l2_ram1:
    .skip 4096
.global mmu_l3_ram1_low
mmu_l3_ram1_low:
    .skip (64 * 4096)
