# Multiboot 1 Header compliance
.section .multiboot
.align 4
.set MULTIBOOT_MAGIC, 0x1BADB002
.set MULTIBOOT_FLAGS, 0x00000003
.set MULTIBOOT_CHECKSUM, -(0x1BADB002 + 0x00000003)

.long MULTIBOOT_MAGIC
.long MULTIBOOT_FLAGS
.long MULTIBOOT_CHECKSUM

.section .text
.code32
.global _start

_start:
    cli
    movl $0xBF000000, %esp

    # Initialize paging structures using fixed addresses above 4MB
    # We use addresses at 0x400000 (4MB) which is safe — QEMU loads
    # the multiboot kernel at 1MB and the BSS is below 4MB for small kernels.
    # For large kernels (16MB BSS), the page tables go at _end + alignment.

    # PML4[0] points to PDPT; zero PML4[1..511] so virtual addresses >= 512 GiB never alias PML4[0]
    movl $pdpt, %eax
    orl $3, %eax
    movl %eax, pml4
    movl $0, pml4+4
    movl $1, %ecx
.map_pml4:
    movl $0, pml4(,%ecx,8)
    movl $0, pml4+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pml4

    # Map ONLY PDPT[0..3] to pd0..pd3 (0..4 GiB identity map) and zero PDPT[4..511]
    movl $pd0, %eax
    orl $3, %eax
    movl %eax, pdpt
    movl $0, pdpt+4

    movl $pd1, %eax
    orl $3, %eax
    movl %eax, pdpt+8
    movl $0, pdpt+12

    movl $pd2, %eax
    orl $3, %eax
    movl %eax, pdpt+16
    movl $0, pdpt+20

    movl $pd3, %eax
    orl $3, %eax
    movl %eax, pdpt+24
    movl $0, pdpt+28

    movl $4, %ecx
.map_pdpt:
    movl $0, pdpt(,%ecx,8)
    movl $0, pdpt+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pdpt

    # Map each PD: 512 entries × 2MB = 1GB per PD, 4 PDs = 4GB total
    # PD0: 0x00000000 .. 0x3FFFFFFF
    movl $0, %ecx
.map_pd0:
    movl %ecx, %eax
    shll $21, %eax
    orl $0x83, %eax # Present | Writable | PageSize (2MB)
    movl %eax, pd0(,%ecx,8)
    movl $0, pd0+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pd0

    # PD1: 0x40000000 .. 0x7FFFFFFF (non-executable PTE_NX = 1 << 63 from instruction 0)
    movl $0, %ecx
.map_pd1:
    movl %ecx, %eax
    shll $21, %eax
    addl $0x40000000, %eax
    orl $0x83, %eax
    movl %eax, pd1(,%ecx,8)
    movl $0x80000000, pd1+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pd1

    # PD2: 0x80000000 .. 0xBFFFFFFF (non-executable PTE_NX = 1 << 63 from instruction 0)
    movl $0, %ecx
.map_pd2:
    movl %ecx, %eax
    shll $21, %eax
    addl $0x80000000, %eax
    orl $0x83, %eax
    movl %eax, pd2(,%ecx,8)
    movl $0x80000000, pd2+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pd2

    # PD3: 0xC0000000 .. 0xFFFFFFFF (includes BGA LFB at 0xFD000000, PTE_NX = 1 << 63)
    movl $0, %ecx
.map_pd3:
    movl %ecx, %eax
    shll $21, %eax
    addl $0xC0000000, %eax
    orl $0x83, %eax
    movl %eax, pd3(,%ecx,8)
    movl $0x80000000, pd3+4(,%ecx,8)
    incl %ecx
    cmpl $512, %ecx
    jl .map_pd3

    # Load PML4 base address into CR3
    movl $pml4, %eax
    movl %eax, %cr3

    # Enable PAE in CR4
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    # Enable Long Mode (bit 8, LME) and No-Execute Enable (bit 11, NXE = 0x800) in EFER MSR
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    # Enable Paging, Write Protect, and Protection (CR0.PG = 1, CR0.WP = 1, CR0.PE = 1)
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16) | 1), %eax
    movl %eax, %cr0

    # Load GDT
    lgdt gdt_desc

    # Far jump to 64-bit segment 0x08
    ljmp $0x08, $long_mode_start

.code64
long_mode_start:
    # Set up 64-bit segment registers
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    # Stack at 3056MB (0xBF000000) within physical RAM below 3GB
    movq $0xBF000000, %rsp

    # Clear direction flag — LLVM generates rep movsb/stosb which require DF=0.
    # The Multiboot spec leaves DF undefined, so we must clear it explicitly.
    cld

    # Enable SSE/SSE2 — Clang emits XMM/YMM instructions for memset/memcpy
    # CR0: clear EM (bit 2), clear TS (bit 3), set MP (bit 1), set NE (bit 5), preserve WP (bit 16)
    movq %cr0, %rax
    andq $~((1 << 2) | (1 << 3)), %rax
    orq $((1 << 16) | (1 << 5) | (1 << 1)), %rax
    movq %rax, %cr0

    # CR4: enable PGE (bit 7), OSFXSR (bit 9), OSXMMEXCPT (bit 10), and
    # explicitly DISABLE FSGSBASE (bit 16) so Ring-3 wrgsbase/wrfsbase raise #UD.
    movq %cr4, %rax
    orq $((1 << 7) | (1 << 9) | (1 << 10)), %rax
    andq $~(1 << 16), %rax
    movq %rax, %cr4

    # Track SMAP activation in %r12 and AVX activation in %r13 for hr_init_bsp_cpu_local
    xorq %r12, %r12
    xorq %r13, %r13

    # Probe CPUID.(EAX=0): check whether structured extended features leaf 7 is supported
    xorl %eax, %eax
    cpuid
    cmpl $7, %eax
    jb .no_leaf7_hardening

    # Probe CPUID.(EAX=7, ECX=0) for SMEP (EBX[7]), SMAP (EBX[20]), and UMIP (ECX[2])
    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    movq %cr4, %rax

    btl $2, %ecx        # ECX[2]: UMIP (blocks CPL=3 SGDT/SIDT/SLDT/STR/SMSW)
    jnc .no_umip
    orq $(1 << 11), %rax
.no_umip:

    btl $7, %ebx        # EBX[7]: SMEP (blocks CPL=0 instruction fetch from PTE_USER pages)
    jnc .no_smep
    orq $(1 << 20), %rax
.no_smep:

    btl $20, %ebx       # EBX[20]: SMAP (blocks CPL=0 data access to PTE_USER without STAC)
    jnc .no_smap
    orq $(1 << 21), %rax
    movq $1, %r12
.no_smap:

    andq $~(1 << 16), %rax # Keep FSGSBASE strictly disabled
    movq %rax, %cr4

    # Ensure RFLAGS.AC (bit 18) is clear before enabling Ring-0 C/Rust execution
    pushfq
    andq $~(1 << 18), (%rsp)
    popfq
.no_leaf7_hardening:

    # Initialize IA32_FS_BASE (0xC0000100), IA32_GS_BASE (0xC0000101), and
    # IA32_KERNEL_GS_BASE (0xC0000102) to 0 prior to per-CPU setup
    xorl %eax, %eax
    xorl %edx, %edx
    movl $0xC0000100, %ecx
    wrmsr
    movl $0xC0000101, %ecx
    wrmsr
    movl $0xC0000102, %ecx
    wrmsr

    # Probe CPUID.(EAX=1): remember RDRAND (ECX[30]) in %r14 and enable AVX if XSAVE (ECX[26])
    xorq %r14, %r14
    movl $1, %eax
    cpuid
    btl $30, %ecx       # ECX[30]: RDRAND
    jnc .no_rdrand_cap
    movq $1, %r14
.no_rdrand_cap:
    btl $26, %ecx       # bit 26 is XSAVE
    jnc .no_avx

    # Enable OSXSAVE (bit 18) in CR4
    movq %cr4, %rax
    orq $(1 << 18), %rax
    movq %rax, %cr4

    # Query supported XCR0 bits via CPUID.(EAX=0Dh, ECX=0):EAX and enable x87 + SSE + AVX.
    movl $0x0D, %eax
    xorl %ecx, %ecx
    cpuid
    andl $7, %eax        # limit to x87 | SSE | AVX
    orl  $3, %eax        # x87 + SSE are always enabled
    btl  $2, %eax
    jnc  .set_xcr0
    movq $1, %r13        # XCR0.AVX enabled
.set_xcr0:
    xorl %ecx, %ecx
    xorl %edx, %edx
    xsetbv
.no_avx:

    # Initialize x87 FPU — sets default control word (round-to-nearest)
    fninit

    # Initialize MXCSR to default: 0x1F80
    #   - Round to nearest (RC=00)
    #   - All exceptions masked
    #   - Flush-to-zero off
    #   - Denormals-are-zeros off
    pushq $0x1F80
    ldmxcsr (%rsp)
    addq $8, %rsp

    # ── TLS (Thread-Local Storage) Initialization ──
    # Servo (jemalloc, SpiderMonkey) uses TLS variables via the Initial Exec model:
    #   mov $TLS_OFFSET, %rax          ; rax = negative offset (e.g. -0x1000)
    #   add %fs:0, %rax                ; rax = TP + TLS_OFFSET (TP read from fs:0)
    #   access (%rax)                  ; load TLS variable
    #
    # x86-64 Variant II TLS layout:
    #   [padding][tdata copy][tbss zeros][TCB]
    #                                   ^--- TP (Thread Pointer) = value at fs:0
    #   TLS vars at TP + negative_offset (-__tls_size .. 0)
    #
    # TCB must have a self-pointer at offset 0: *(TP) = TP

    # 1. Compute TP = tls_block + ALIGN_UP(tls_size, 4096)
    # x86-64 ELF TLS Variant II: TP is aligned to p_align (4096), so TP = tls_block + 0x2000
    movabsq $tls_block, %rax
    movabsq $__tls_size, %rcx
    addq $4095, %rcx
    andq $-4096, %rcx                 # rcx = aligned TLS size (0x2000)
    addq %rcx, %rax                   # rax = TP (Thread Pointer)

    # 2. Store self-pointer at TP[0] (TCB self-reference) and preserve TP in %r15
    movq %rax, %r15
    movq %r15, (%r15)

    # 3. Dynamically seed stack canary at TP[0x28] via RDRAND mixed with RDTSC + SplitMix64
    xorq %r8, %r8
    testq %r14, %r14
    jz .Lcanary_tsc_mix
    movl $4, %ecx
.Lcanary_rdrand_retry:
    rdrand %r8
    jc .Lcanary_tsc_mix
    pause
    decl %ecx
    jnz .Lcanary_rdrand_retry
.Lcanary_tsc_mix:
    rdtsc
    shlq $32, %rdx
    orq %rax, %rdx
    xorq %r8, %rdx
    movabsq $0x9E3779B97F4A7C15, %rcx
    addq %rcx, %rdx
    movq %rdx, %rax
    shrq $30, %rax
    xorq %rax, %rdx
    movabsq $0xBF58476D1CE4E5B9, %rcx
    imulq %rcx, %rdx
    movq %rdx, %rax
    shrq $27, %rax
    xorq %rax, %rdx
    movabsq $0x94D049BB133111EB, %rcx
    imulq %rcx, %rdx
    andq $-256, %rdx                  # NUL low byte mitigates C string over-reads
    jnz .Lcanary_store
    movabsq $0xA5C35A3CF00D1300, %rdx # Non-zero safety floor if low-masked output was 0
.Lcanary_store:
    movq %rdx, 0x28(%r15)

    # 4. Set FS base = TP and initialize BSP CpuLocal (%gs = &CPU_LOCALS[0], KERNEL_GS_BASE = 0)
    movq %r15, KERNEL_FS_BASE_SAVED(%rip)
    movq %r15, %rax
    movq %r15, %rdx
    shrq $32, %rdx
    movl $0xC0000100, %ecx            # MSR_FS_BASE
    wrmsr

    movq %r15, %rdi                   # arg0: kernel_fs_base = TP
    movq %rsp, %rsi                   # arg1: initial_rsp0
    movq %r12, %rdx                   # arg2: smap_enabled
    movq %r13, %rcx                   # arg3: avx_enabled
    call hr_init_bsp_cpu_local
    xorq %r12, %r12
    xorq %r13, %r13
    xorq %r14, %r14
    xorq %r15, %r15

    # 5. Copy .tdata template into (TP - aligned_tls_size) = tls_block
    movabsq $tls_block, %rdi          # rdi = tls_block (TP - 0x2000)
    movabsq $__tdata_start, %rsi      # src (linker's .tdata template)
    movabsq $__tdata_end, %rcx
    subq %rsi, %rcx                   # rcx = tdata size in bytes
    cld
    rep movsb

    # Save pristine .tdata template for spawned threads before any runtime init
    call save_pristine_tdata

    # Enable SCE in EFER MSR (0xC0000080)
    movl $0xC0000080, %ecx
    rdmsr
    orl $1, %eax
    wrmsr

    # Set STAR MSR (0xC0000081): CS=0x08 in bits [47:32], User base=0x13 (RPL=3) in bits [63:48]
    # (AMD64 SYSRETQ sets CS=(base+16)|3=0x23 and SS=base+8 without forcing RPL=3, so base MUST be 0x13 -> SS=0x1B)
    movl $0xC0000081, %ecx
    movl $0x00000000, %eax
    movl $0x00130008, %edx
    wrmsr

    # Set LSTAR MSR (0xC0000082): target address = syscall_asm_entry
    movabsq $syscall_asm_entry, %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000082, %ecx
    wrmsr

    # Set SFMASK MSR (0xC0000084): clear IF | TF | DF | IOPL | NT | AC (0x47700)
    movl $0xC0000084, %ecx
    movl $0x47700, %eax
    xorl %edx, %edx
    wrmsr

    # Initialize the HR-Lang runtime (heap allocator, struct registry, etc.)
    call hr_runtime_init

    # Call OPENSSL_cpuid_setup directly to initialize CPU feature detection.
    call aws_lc_0_41_0_OPENSSL_cpuid_setup

    # Set up IDT, PIC, and PIT for timer/keyboard interrupts
    call hr_idt_init

    # Call the main entry point (emitted by HR compiler)
    # __hr_main initializes HR-Lang constants then call main
    call __hr_main
    call main

    # Cleanup
    call hr_runtime_cleanup

.hang:
    hlt
    jmp .hang

.global syscall_asm_entry
syscall_asm_entry:
    # 1. Switch GS from untrusted Ring-3 GS to per-CPU CpuLocal (IA32_FMASK already cleared
    #    IF | TF | DF | IOPL | NT | AC), switch CR3 from KPTI user shadow PML4 to full
    #    kernel_cr3 (%gs:0x88) using saved %rsp as scratch, and pivot onto CpuLocal.kernel_rsp0.
    swapgs
    movq %rsp, %gs:8                  # CpuLocal.user_rsp_scratch = untrusted user RSP
    movq %gs:0x88, %rsp               # CpuLocal.kernel_cr3 (0 when KPTI not armed)
    testq %rsp, %rsp
    jz .Lsyscall_kpti_enter_done
    movq %rsp, %cr3
.Lsyscall_kpti_enter_done:
    movq %gs:0, %rsp                  # RSP = CpuLocal.kernel_rsp0 (mirrors TSS.rsp0)

    # 2. Save user return frame and caller GPRs on kernel stack
    pushq %gs:8                       # 72(%rbp): User RSP
    pushq %rcx                        # 64(%rbp): User RIP (set by syscall)
    pushq %r11                        # 56(%rbp): User RFLAGS (set by syscall)
    pushq %rbp                        # 48(%rbp): User RBP
    pushq %rdi                        # 40(%rbp): User RDI (arg 0)
    pushq %rsi                        # 32(%rbp): User RSI (arg 1)
    pushq %rdx                        # 24(%rbp): User RDX (arg 2)
    pushq %r8                         # 16(%rbp): User R8  (arg 4)
    pushq %r9                         #  8(%rbp): User R9  (arg 5)
    pushq %r10                        #  0(%rbp): User R10 (arg 3)

    # 3. Anchor GPR frame in RBP; load kernel FS_BASE only when user_fs_base != kernel_fs_base (PERF-01)
    movq %rsp, %rbp
    movq %rax, %r11                   # Preserve syscall number across optional wrmsr
    movq %gs:16, %rax                 # CpuLocal.kernel_fs_base
    testq %rax, %rax
    jnz .Lsyscall_have_kfs
    movq KERNEL_FS_BASE_SAVED(%rip), %rax
    movq %rax, %gs:16
.Lsyscall_have_kfs:
    pushq %rax                        # -8(%rbp) = loaded_kfs_base
    pushq $0                          # -16(%rbp) = alignment pad
    testq %rax, %rax
    jz .Lsyscall_fs_done
    cmpq %gs:24, %rax                 # Skip wrmsr when CpuLocal.user_fs_base == kernel_fs_base
    je .Lsyscall_fs_done
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000100, %ecx            # MSR_FS_BASE
    wrmsr
.Lsyscall_fs_done:

    # 4. Align RSP to 16 bytes, save caller MXCSR + xmm0..xmm15 (272 bytes), load default 0x1F80
    andq $-16, %rsp
    subq $272, %rsp
    stmxcsr 256(%rsp)
    movl $0x1F80, 260(%rsp)
    ldmxcsr 260(%rsp)
    movdqu %xmm0, 0(%rsp)
    movdqu %xmm1, 16(%rsp)
    movdqu %xmm2, 32(%rsp)
    movdqu %xmm3, 48(%rsp)
    movdqu %xmm4, 64(%rsp)
    movdqu %xmm5, 80(%rsp)
    movdqu %xmm6, 96(%rsp)
    movdqu %xmm7, 112(%rsp)
    movdqu %xmm8, 128(%rsp)
    movdqu %xmm9, 144(%rsp)
    movdqu %xmm10, 160(%rsp)
    movdqu %xmm11, 176(%rsp)
    movdqu %xmm12, 192(%rsp)
    movdqu %xmm13, 208(%rsp)
    movdqu %xmm14, 224(%rsp)
    movdqu %xmm15, 240(%rsp)

    # 5. Push 7th C argument (%r9 = syscall arg 5) while keeping RSP % 16 == 0 before call
    subq $8, %rsp
    pushq 8(%rbp)

    # 6. Dispatch via hr_syscall_entry_dispatch (routes ABI_HROS_MICROKERNEL vs ABI_POSIX_COMPAT)
    movq 24(%rbp), %rcx               # C arg 4 = User RDX (arg 2)
    movq 16(%rbp), %r9                # C arg 6 = User R8  (arg 4)
    movq 0(%rbp), %r8                 # C arg 5 = User R10 (arg 3)
    movq 32(%rbp), %rdx               # C arg 3 = User RSI (arg 1)
    movq 40(%rbp), %rsi               # C arg 2 = User RDI (arg 0)
    movq %r11, %rdi                   # C arg 1 = syscall number
    call hr_syscall_entry_dispatch

    # 7. Discard 7th argument slot and restore xmm0..xmm15 + sanitized caller MXCSR
    addq $16, %rsp
    movdqu 240(%rsp), %xmm15
    movdqu 224(%rsp), %xmm14
    movdqu 208(%rsp), %xmm13
    movdqu 192(%rsp), %xmm12
    movdqu 176(%rsp), %xmm11
    movdqu 160(%rsp), %xmm10
    movdqu 144(%rsp), %xmm9
    movdqu 128(%rsp), %xmm8
    movdqu 112(%rsp), %xmm7
    movdqu 96(%rsp), %xmm6
    movdqu 80(%rsp), %xmm5
    movdqu 64(%rsp), %xmm4
    movdqu 48(%rsp), %xmm3
    movdqu 32(%rsp), %xmm2
    movdqu 16(%rsp), %xmm1
    movdqu 0(%rsp), %xmm0
    andl $0xFFFF, 256(%rsp)
    ldmxcsr 256(%rsp)

    # 8. Disable interrupts and restore validated lower-canonical CpuLocal.user_fs_base (%gs:24),
    #    skipping wrmsr whenever user_fs_base == active IA32_FS_BASE (PERF-01).
    cli
    movq %rax, %r11                   # Preserve syscall return value
    cmpq $0, %gs:56                   # CpuLocal.abi_mode == ABI_POSIX_COMPAT?
    jne .Lsyscall_restore_mode1_fs

    # In POSIX compat mode, capture any direct lower-canonical ARCH_SET_FS wrmsr into %gs:24.
    movl $0xC0000100, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rax, %rdx                    # %rdx = current IA32_FS_BASE
    cmpq -8(%rbp), %rdx
    je .Lsyscall_apply_user_fs
    movq %rdx, %rax
    shrq $47, %rax
    jnz .Lsyscall_apply_user_fs       # Never cache non-canonical/upper-half FS into user_fs_base
    movq %rdx, %gs:24
    jmp .Lsyscall_fs_exit_done

.Lsyscall_restore_mode1_fs:
    movq -8(%rbp), %rdx               # Active FS_BASE in mode 1 is kernel_fs_base

.Lsyscall_apply_user_fs:
    movq %gs:24, %rax                 # Desired lower-canonical user_fs_base
    movq %rax, %rcx
    shrq $47, %rcx
    jz .Lsyscall_ufs_canonical
    xorq %rax, %rax                   # Clamp any corrupted non-lower-canonical value to 0
    movq %rax, %gs:24
.Lsyscall_ufs_canonical:
    cmpq %rdx, %rax
    je .Lsyscall_fs_exit_done         # PERF-01: skip wrmsr when unchanged
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000100, %ecx
    wrmsr

.Lsyscall_fs_exit_done:
    movq %r11, %rax                   # Restore syscall return value
    movq %rbp, %rsp

    # 9. Restore caller GPRs, strictly sanitize %r11 RFLAGS, and verify BOTH %rcx (RIP) and
    #    user %rsp are strictly below 0x0000_7FFF_FFFF_F000 before executing swapgs + sysretq.
    popq %r10
    popq %r9
    popq %r8
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rbp
    popq %r11
    andq $0x00200DD5, %r11            # Allow only CF|PF|AF|ZF|SF|TF|DF|OF|ID; clear IOPL/NT/AC/RF/VM
    orq $0x202, %r11                  # Enforce IF=1 and architectural bit 1=1
    popq %rcx
    pushq %rax                        # Preserve retval; 0(%rsp)=rax, 8(%rsp)=user_rsp
    movabsq $0x00007FFFFFFFF000, %rax
    cmpq %rax, %rcx
    jae .Lsyscall_iret_fallback
    cmpq %rax, 8(%rsp)
    jae .Lsyscall_iret_fallback
    popq %rax
    popq %gs:8                        # Park validated lower-canonical user RSP in user_rsp_scratch
    movq %gs:0x80, %rsp               # CpuLocal.user_kpti_cr3 (minimal KPTI user shadow PML4)
    testq %rsp, %rsp
    jz .Lsyscall_kpti_exit_done
    movq %rsp, %cr3
.Lsyscall_kpti_exit_done:
    movq %gs:8, %rsp                  # Restore validated lower-canonical user RSP
    swapgs                            # Restore user GS_BASE and park CpuLocal in IA32_KERNEL_GS_BASE
    sysretq                           # Return to Ring 3 (CS=0x23, SS=0x1B, RIP=RCX, RFLAGS=R11)

.Lsyscall_iret_fallback:
    # Slow-path for non-canonical/boundary %rcx or user %rsp: construct 5-qword iretq frame on
    # CpuLocal.kernel_rsp0 so sysretq NEVER faults at CPL=0 with a user-controlled %rsp!
    popq %rax                         # Restore retval; 0(%rsp) = user_rsp
    pushq 0(%rsp)                     # 0(%rsp) = user_rsp, 8(%rsp) = user_rsp
    movq $0x1B, 8(%rsp)               # 8(%rsp) = User SS (0x1B), 0(%rsp) = User RSP
    pushq %r11                        # Sanitized User RFLAGS
    pushq $0x23                       # User CS (0x23)
    pushq %rcx                        # User RIP (%rcx)
    pushq %rax                        # Preserve retval across KPTI CR3 switch
    movq %gs:0x80, %rax               # CpuLocal.user_kpti_cr3
    testq %rax, %rax
    jz .Lsyscall_iret_kpti_done
    movq %rax, %cr3
.Lsyscall_iret_kpti_done:
    popq %rax
    swapgs                            # Swap to user GS; if iretq raises #GP, isr_common_stub swaps back
.global syscall_iret_label
syscall_iret_label:
    iretq

# KPTI Ring-3 entry trampoline (lives in .boot_text right next to syscall_asm_entry so its
# code page is mapped in user_kpti_cr3):
#   rdi = entry_rip, rsi = user_rsp, rdx = user_rdi, rcx = avx_on, r8 = user_kpti_cr3
.global kpti_enter_ring3_trampoline
kpti_enter_ring3_trampoline:
    cli
    movq %gs:0, %rsp                  # Pivot onto KPTI-mapped CpuLocal.kernel_rsp0
    andq $-16, %rsp
    fninit
    pushq $0x1F80
    ldmxcsr (%rsp)
    addq $8, %rsp
    testq %rcx, %rcx
    jz .Lkpti_r3_no_avx
    vzeroall
    jmp .Lkpti_r3_simd_done
.Lkpti_r3_no_avx:
    pxor %xmm0, %xmm0
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    pxor %xmm3, %xmm3
    pxor %xmm4, %xmm4
    pxor %xmm5, %xmm5
    pxor %xmm6, %xmm6
    pxor %xmm7, %xmm7
    pxor %xmm8, %xmm8
    pxor %xmm9, %xmm9
    pxor %xmm10, %xmm10
    pxor %xmm11, %xmm11
    pxor %xmm12, %xmm12
    pxor %xmm13, %xmm13
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
.Lkpti_r3_simd_done:
    pushq $0x1B                       # User SS
    pushq %rsi                        # User RSP
    pushq $0x202                      # Sanitized User RFLAGS (IF=1, IOPL=0, AC=0)
    pushq $0x23                       # User CS
    pushq %rdi                        # User RIP
    movq %rdx, %rdi                   # User RDI argument
    testq %r8, %r8
    jz .Lkpti_r3_no_cr3
    movq %r8, %cr3                    # Load minimal KPTI shadow user PML4 right before swapgs+iretq
.Lkpti_r3_no_cr3:
    xorl %eax, %eax
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %esi, %esi
    xorl %ebp, %ebp
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
    swapgs
    iretq
.global kpti_trampoline_code_end
kpti_trampoline_code_end:

# ── SMP AP SIPI Trampoline (copied to physical 0x8000, SIPI vector 0x08, < 512 bytes) ──
.set AP_TRAMP_BASE, 0x8000

.align 16
.code16
.global ap_trampoline_start
.global ap_trampoline_data
.global ap_trampoline_end
ap_trampoline_start:
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    lgdtl (AP_TRAMP_BASE + (.Lap_gdt_desc - ap_trampoline_start))
    movl %cr0, %eax
    orl $1, %eax                      # CR0.PE = 1 (32-bit Protected Mode)
    movl %eax, %cr0
    ljmpl $0x08, $(AP_TRAMP_BASE + (.Lap_pm32 - ap_trampoline_start))

.code32
.align 4
.Lap_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    # Load kernel PML4 physical address from ap_trampoline_data+0
    movl (AP_TRAMP_BASE + (ap_trampoline_data - ap_trampoline_start)), %eax
    movl %eax, %cr3
    # Enable PAE (CR4.PAE = bit 5)
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4
    # Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr
    # Enable Paging + Write Protect + Protection (CR0.PG | CR0.WP | CR0.PE)
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16) | 1), %eax
    movl %eax, %cr0
    ljmpl $0x18, $(AP_TRAMP_BASE + (.Lap_lm64 - ap_trampoline_start))

.code64
.align 8
.Lap_lm64:
    movw $0x20, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    # Enable caches (clear CD|NW from reset CR0=0x60000010) and baseline SSE/SSE2 before Rust entry
    movq %cr0, %rax
    andq $~((1 << 30) | (1 << 29) | (1 << 2) | (1 << 3)), %rax
    orq $((1 << 16) | (1 << 5) | (1 << 1)), %rax
    movq %rax, %cr0
    movq %cr4, %rax
    orq $((1 << 7) | (1 << 9) | (1 << 10)), %rax
    andq $~(1 << 16), %rax
    movq %rax, %cr4
    # Load stack_top (+8), cpu_idx (+16), entry_addr (+24) and call Rust AP entry
    movl $(AP_TRAMP_BASE + (ap_trampoline_data - ap_trampoline_start)), %ebx
    movq 8(%rbx), %rsp
    andq $-16, %rsp
    movq 16(%rbx), %rdi
    movq 24(%rbx), %rax
    call *%rax
.Lap_halt:
    cli
    hlt
    jmp .Lap_halt

.align 8
.Lap_gdt:
    # Pre-set Accessed bit (0x01) on all descriptors so loading segments never writes to R-X 0x8000 under CR0.WP=1!
    .quad 0x0000000000000000          # 0x00: Null descriptor
    .quad 0x00CF9B000000FFFF          # 0x08: 32-bit Code (Accessed=1, base=0, limit=4GB, D=1, G=1)
    .quad 0x00CF93000000FFFF          # 0x10: 32-bit Data (Accessed=1, base=0, limit=4GB, B=1, G=1)
    .quad 0x00209B0000000000          # 0x18: 64-bit Code (Accessed=1, L=1, DPL=0)
    .quad 0x0000930000000000          # 0x20: 64-bit Data (Accessed=1, DPL=0)
.Lap_gdt_desc:
    .word . - .Lap_gdt - 1
    .long (AP_TRAMP_BASE + (.Lap_gdt - ap_trampoline_start))

.align 8
ap_trampoline_data:
    .long 0                           # +0:  u32 cr3
    .long 0                           # +4:  padding
    .quad 0                           # +8:  u64 stack_top
    .quad 0                           # +16: u64 cpu_idx
    .quad 0                           # +24: u64 entry_addr
ap_trampoline_end:

# Page tables in DATA — protected from BSS clearing
.section .data
.align 4096
.global pml4
pml4:
    .skip 4096
.global pdpt
pdpt:
    .skip 4096
.global pd0
pd0:
    .skip 4096
.global pd1
pd1:
    .skip 4096
.global pd2
pd2:
    .skip 4096
.global pd3
pd3:
    .skip 4096

# TLS block — used by Servo's jemalloc and SpiderMonkey for thread-local storage.
# The FS base register is set to point to the END of this block during boot.
# TLS variables are accessed via negative offsets from FS base.
.align 4096
.global tls_block
tls_block:
    .skip 65536

.section .data
.align 8
gdt:
    .quad 0x0000000000000000 # 0x00: Null descriptor
    .quad 0x00209A0000000000 # 0x08: Kernel Code (L=1, Type=code, DPL=0)
    .quad 0x0000920000000000 # 0x10: Kernel Data (Type=data, DPL=0)
    .quad 0x0000F20000000000 # 0x18: User Data   (Type=data, DPL=3)
    .quad 0x0020FA0000000000 # 0x20: User Code   (L=1, Type=code, DPL=3)
gdt_desc:
    .word . - gdt - 1
    .quad gdt

