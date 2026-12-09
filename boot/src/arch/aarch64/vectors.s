// AArch64 Exception Vector Table for HR-OS
// Every vector slot (16 * 0x80 = 0x800 bytes, 2 KiB-aligned) branches to a safe out-of-line stub
// preserving full GPR + NEON/FP (`q0..q31`, `fpcr`, `fpsr`, `tpidr_el0`, `elr_el1`, `spsr_el1`).
// Zero silent `wfe; b .` hangs on EL0 or EL1 faults: non-SVC exceptions route into
// `hr_aarch64_exception_handler`, logging `ESR_EL1`/`FAR_EL1`/`ELR_EL1` and cleanly unwinding
// EL0 faults back to EL1 supervisor.

.section .text
.global _vectors
.global vec_el1_sp0_sync
.global vec_el1_spx_sync
.global vec_el1_spx_irq
.global vec_el0_a64_sync
.global vec_el0_a64_irq
.global hr_aarch64_install_vbar_only
.global hr_aarch64_set_vbar

// Save x0..x30, tpidr_el0, elr_el1, spsr_el1, fpcr, fpsr, and q0..q31
// (800 bytes = 50 * 16, strictly 16B-aligned and non-overlapping)
.macro SAVE_REGS
    sub     sp, sp, #800
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    mrs     x21, tpidr_el0
    stp     x30, x21, [sp, #240]
    mrs     x21, elr_el1
    mrs     x22, spsr_el1
    stp     x21, x22, [sp, #256]
    mrs     x21, fpcr
    mrs     x22, fpsr
    stp     x21, x22, [sp, #272]
    stp     q0,  q1,  [sp, #288]
    stp     q2,  q3,  [sp, #320]
    stp     q4,  q5,  [sp, #352]
    stp     q6,  q7,  [sp, #384]
    stp     q8,  q9,  [sp, #416]
    stp     q10, q11, [sp, #448]
    stp     q12, q13, [sp, #480]
    stp     q14, q15, [sp, #512]
    stp     q16, q17, [sp, #544]
    stp     q18, q19, [sp, #576]
    stp     q20, q21, [sp, #608]
    stp     q22, q23, [sp, #640]
    stp     q24, q25, [sp, #672]
    stp     q26, q27, [sp, #704]
    stp     q28, q29, [sp, #736]
    stp     q30, q31, [sp, #768]
.endm

// Restore q0..q31, fpcr, fpsr, elr_el1, spsr_el1, tpidr_el0, and x0..x30
.macro RESTORE_REGS
    ldp     q0,  q1,  [sp, #288]
    ldp     q2,  q3,  [sp, #320]
    ldp     q4,  q5,  [sp, #352]
    ldp     q6,  q7,  [sp, #384]
    ldp     q8,  q9,  [sp, #416]
    ldp     q10, q11, [sp, #448]
    ldp     q12, q13, [sp, #480]
    ldp     q14, q15, [sp, #512]
    ldp     q16, q17, [sp, #544]
    ldp     q18, q19, [sp, #576]
    ldp     q20, q21, [sp, #608]
    ldp     q22, q23, [sp, #640]
    ldp     q24, q25, [sp, #672]
    ldp     q26, q27, [sp, #704]
    ldp     q28, q29, [sp, #736]
    ldp     q30, q31, [sp, #768]
    ldp     x21, x22, [sp, #272]
    msr     fpcr, x21
    msr     fpsr, x22
    ldp     x21, x22, [sp, #256]
    msr     elr_el1, x21
    msr     spsr_el1, x22
    ldp     x30, x21, [sp, #240]
    msr     tpidr_el0, x21
    ldp     x0,  x1,  [sp, #0]
    ldp     x2,  x3,  [sp, #16]
    ldp     x4,  x5,  [sp, #32]
    ldp     x6,  x7,  [sp, #48]
    ldp     x8,  x9,  [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    add     sp, sp, #800
.endm

.macro VECTOR_SLOT label, target
.balign 0x80
\label:
    b       \target
.endm

// ─── Exception Vector Table (16 * 0x80 = 0x800 bytes) ───────────
.balign 2048
_vectors:
// Current EL, SP0 (+0x000 .. +0x180)
VECTOR_SLOT vec_el1_sp0_sync,   stub_el1_fault_sync
VECTOR_SLOT vec_el1_sp0_irq,    stub_el1_spx_irq
VECTOR_SLOT vec_el1_sp0_fiq,    stub_el1_fault_fiq
VECTOR_SLOT vec_el1_sp0_serror, stub_el1_fault_serror

// Current EL, SPx (+0x200 .. +0x380)
VECTOR_SLOT vec_el1_spx_sync,   stub_el1_fault_sync
VECTOR_SLOT vec_el1_spx_irq,    stub_el1_spx_irq
VECTOR_SLOT vec_el1_spx_fiq,    stub_el1_fault_fiq
VECTOR_SLOT vec_el1_spx_serror, stub_el1_fault_serror

// Lower EL, AArch64 (+0x400 .. +0x580)
VECTOR_SLOT vec_el0_a64_sync,   stub_el0_a64_sync
VECTOR_SLOT vec_el0_a64_irq,    stub_el0_a64_irq
VECTOR_SLOT vec_el0_a64_fiq,    stub_el0_fault_fiq
VECTOR_SLOT vec_el0_a64_serror, stub_el0_fault_serror

// Lower EL, AArch32 (+0x600 .. +0x780)
VECTOR_SLOT vec_el0_a32_sync,   stub_el0_a32_fault
VECTOR_SLOT vec_el0_a32_irq,    stub_el0_a64_irq
VECTOR_SLOT vec_el0_a32_fiq,    stub_el0_fault_fiq
VECTOR_SLOT vec_el0_a32_serror, stub_el0_fault_serror
.balign 0x80

// ─── Out-of-line Exception & IRQ Stubs ──────────────────────────

stub_el1_spx_irq:
    SAVE_REGS
    bl      hr_aarch64_irq_handler
    RESTORE_REGS
    eret

stub_el0_a64_sync:
    SAVE_REGS
    mrs     x4, esr_el1
    lsr     x5, x4, #26
    cmp     x5, #0x15
    b.ne    stub_el0_sync_fault_saved

    ldr     x0, [sp, #64]             // x8 = syscall number
    cmp     x0, #139                  // SYS_RT_SIGRETURN
    b.eq    stub_el0_rt_sigreturn
    ldr     x1, [sp, #0]              // x0 = arg0
    ldr     x2, [sp, #8]              // x1 = arg1
    ldr     x3, [sp, #16]             // x2 = arg2
    ldr     x4, [sp, #24]             // x3 = arg3
    ldr     x5, [sp, #32]             // x4 = arg4
    ldr     x6, [sp, #40]             // x5 = arg5
    bl      hr_aarch64_svc_handler
    str     x0, [sp, #0]
    // Preserve any deliberate EL0 TLS update (e.g. CLONE_SETTLS / ARCH_SET_FS) written during SVC
    mrs     x21, tpidr_el0
    str     x21, [sp, #248]
    RESTORE_REGS
    eret

stub_el0_rt_sigreturn:
    mov     x0, sp
    bl      hr_aarch64_rt_sigreturn
    cbz     x0, stub_el0_sync_fault_saved
    RESTORE_REGS
    eret

stub_el0_sync_fault_saved:
    mov     x0, sp                    // arg0: *mut Aarch64TrapFrame
    mov     x1, #1                    // arg1: from_el0 = 1
    mov     x2, #0                    // arg2: vec_kind = 0 (sync)
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el0_fault_fiq:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #1
    mov     x2, #2                    // vec_kind = 2 (fiq)
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el0_fault_serror:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #1
    mov     x2, #3                    // vec_kind = 3 (serror)
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el0_a32_fault:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #1
    mov     x2, #4                    // vec_kind = 4 (aarch32)
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el1_fault_sync:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #0                    // from_el0 = 0 (EL1)
    mov     x2, #0                    // vec_kind = 0 (sync)
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el1_fault_fiq:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #0
    mov     x2, #2
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el1_fault_serror:
    SAVE_REGS
    mov     x0, sp
    mov     x1, #0
    mov     x2, #3
    bl      hr_aarch64_exception_handler
    cbz     x0, .L_fatal_park
    RESTORE_REGS
    eret

stub_el0_a64_irq:
    SAVE_REGS
    bl      hr_aarch64_irq_handler
    RESTORE_REGS
    eret

.L_fatal_park:
    msr     daifset, #0xf
1:
    wfe
    b       1b

// ─── VBAR_EL1 setup helpers ─────────────────────────────────────
hr_aarch64_install_vbar_only:
    adrp    x0, _vectors
    add     x0, x0, :lo12:_vectors
    msr     vbar_el1, x0
    isb
    ret

hr_aarch64_set_vbar:
    adrp    x0, _vectors
    add     x0, x0, :lo12:_vectors
    msr     vbar_el1, x0
    isb
    msr     daifclr, #2
    ret
