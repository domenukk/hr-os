//! Ring-3 / EL0t hardware entry (with full GPR + XMM/YMM/NEON register scrubbing and `swapgs`),
//! `FXSAVE`/`FXRSTOR`, and isolated `user_pml4` deep-copy creation & SMP-safe teardown.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;
use core::sync::atomic::Ordering;

use libhr_common::kernel_layout::MAX_USER_PML4;

#[cfg(target_arch = "aarch64")]
use super::alias_wx::{
    AA64_AP_EL0_BIT, AA64_AP_RO_BIT, AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK,
    AA64_DESC_VALID, AA64_PHYS_MASK, AA64_PXN, AA64_SW_COMMITTED, AA64_SW_GUARD, AA64_SW_PROT_NONE,
    AA64_UXN,
};
#[cfg(target_arch = "x86_64")]
use super::KERNEL_FS_BASE_SAVED;
use super::{
    alias_wx::{
        bump_vma_mutation_epoch, is_low4g_buddy_phys, release_unmapped_pte_wx_locked,
        restore_buddy_alias_writable_or_count,
    },
    clean_kernel_pml4, count_online_cpus, hr_ap_ipi_shootdown, hr_buddy_free, hr_get_active_pml4,
    is_buddy_managed_addr, pt_spin_lock, pt_spin_unlock, register_live_user_pml4_locked,
    release_frame_ref_should_free, unregister_live_user_pml4_locked, DESTROY_FREE_BATCH,
    KERNEL_PML4, PAGE_SIZE, PHYS_ADDR_MASK,
};
#[cfg(not(target_arch = "aarch64"))]
use super::{
    hr_buddy_alloc, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_PROT_NONE, PTE_SW_COMMITTED, PTE_SW_GUARD,
    PTE_USER, PTE_WRITABLE,
};

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
core::arch::global_asm!(".weak kpti_enter_ring3_trampoline");

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
extern "C" {
    #[linkage = "weak"]
    static kpti_enter_ring3_trampoline: *const u8;
}

/// Scrubs all non-`rdi` GPRs, x87, MXCSR, XMM/YMM (`vzeroall` when AVX enabled, else `xmm0..15`),
/// `IA32_FS_BASE`, `IA32_KERNEL_GS_BASE`, and kernel `RFLAGS` (`0x202`), activates per-process
/// KPTI `user_kpti_cr3`, and executes paired `swapgs` + `iretq` into genuine hardware `CPL=3`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub(crate) unsafe fn enter_ring3_with_rdi(entry_rip: u64, user_rsp: u64, user_rdi: u64) -> ! {
    asm!("cli", options(nomem, nostack));
    let local = crate::cpu_local::current_cpu_local_ptr();
    let cur_kfs = crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_FS_BASE);
    if cur_kfs != 0 {
        KERNEL_FS_BASE_SAVED.store(cur_kfs, Ordering::Release);
        core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, cur_kfs);
    }
    core::ptr::write_volatile(&raw mut (*local).user_fs_base, 0);
    if cur_kfs != 0 {
        crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, 0);
    }
    if core::ptr::read_volatile(&raw const (*local).kernel_rsp0) < PAGE_SIZE {
        let safe_rsp0 = crate::gdt::emergency_kernel_stack_top() & !0xF;
        core::ptr::write_volatile(&raw mut (*local).kernel_rsp0, safe_rsp0);
    }
    // Ensure Ring-0 GS is CPU_LOCALS[cpu] and Ring-3 GS starts strictly at 0 prior to `swapgs`.
    let self_addr = local as usize as u64;
    crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_GS_BASE, self_addr);
    crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_KERNEL_GS_BASE, 0);

    // Prepare per-process KPTI shadow user PML4 so Ring 3 executes with kernel secrets unmapped.
    let full_cr3 = (crate::hw_io::hr_read_cr3() as u64) & PHYS_ADDR_MASK;
    let user_kpti_cr3 = if full_cr3 != 0 {
        super::kpti::ensure_kpti_user_pml4(full_cr3)
    } else {
        0
    };
    core::ptr::write_volatile(&raw mut (*local).kernel_cr3, full_cr3);
    core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, user_kpti_cr3);

    let avx_on = u64::from(crate::cpu_local::AVX_ACTIVE.load(Ordering::Relaxed));
    #[cfg(all(target_os = "none", not(test)))]
    {
        let tramp_addr = core::ptr::read_volatile(&raw const kpti_enter_ring3_trampoline) as usize;
        if tramp_addr != 0 {
            let tramp: unsafe extern "C" fn(u64, u64, u64, u64, u64) -> ! =
                core::mem::transmute(tramp_addr);
            tramp(entry_rip, user_rsp, user_rdi, avx_on, user_kpti_cr3);
        }
    }

    asm!(
        "mov rsp, qword ptr gs:[0]",
        "and rsp, -16",
        "fninit",
        "push 0x1F80",
        "ldmxcsr dword ptr [rsp]",
        "add rsp, 8",
        "test {avx}, {avx}",
        "jz 2f",
        "vzeroall",
        "jmp 3f",
        "2:",
        "pxor xmm0, xmm0",
        "pxor xmm1, xmm1",
        "pxor xmm2, xmm2",
        "pxor xmm3, xmm3",
        "pxor xmm4, xmm4",
        "pxor xmm5, xmm5",
        "pxor xmm6, xmm6",
        "pxor xmm7, xmm7",
        "pxor xmm8, xmm8",
        "pxor xmm9, xmm9",
        "pxor xmm10, xmm10",
        "pxor xmm11, xmm11",
        "pxor xmm12, xmm12",
        "pxor xmm13, xmm13",
        "pxor xmm14, xmm14",
        "pxor xmm15, xmm15",
        "3:",
        "push 0x1b",
        "push {ursp}",
        "push 0x202",
        "push 0x23",
        "push {urip}",
        "mov rdi, {urdi}",
        "test {kpti}, {kpti}",
        "jz 4f",
        "mov cr3, {kpti}",
        "4:",
        "xor eax, eax",
        "xor ebx, ebx",
        "xor ecx, ecx",
        "xor edx, edx",
        "xor esi, esi",
        "xor ebp, ebp",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "xor r12d, r12d",
        "xor r13d, r13d",
        "xor r14d, r14d",
        "xor r15d, r15d",
        "swapgs",
        "iretq",
        urip = in(reg) entry_rip,
        ursp = in(reg) user_rsp,
        urdi = in(reg) user_rdi,
        avx = in(reg) avx_on,
        kpti = in(reg) user_kpti_cr3,
        options(noreturn)
    );
}

#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub extern "C" fn hr_enter_ring3(entry_rip: u64, user_rsp: u64) {
    unsafe { enter_ring3_with_rdi(entry_rip, user_rsp, 0) }
}

#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn hr_enter_ring3(entry_rip: u64, user_rsp: u64) {
    hr_enter_ring3_with_arg(entry_rip, user_rsp, 0)
}

/// Scrubs all non-`x0` GPRs (`x1..x30`), all 32 NEON/FP registers (`v0..v31`), `fpcr`, `fpsr`,
/// `tpidr_el0`, and `SPSR_EL1` (`0x0` = `EL0t`), then transitions to hardware `EL0t` via `eret`.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn hr_enter_ring3_with_arg(entry_pc: u64, user_sp: u64, arg: u64) -> ! {
    unsafe {
        asm!(
            "msr daifset, #0xf",
            "msr tpidr_el0, xzr",
            "msr fpcr, xzr",
            "msr fpsr, xzr",
            "msr sp_el0, {sp}",
            "msr elr_el1, {pc}",
            "msr spsr_el1, xzr",
            "mov x0, {arg_val}",
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v8.2d, #0",
            "movi v9.2d, #0",
            "movi v10.2d, #0",
            "movi v11.2d, #0",
            "movi v12.2d, #0",
            "movi v13.2d, #0",
            "movi v14.2d, #0",
            "movi v15.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "mov x18, xzr",
            "mov x19, xzr",
            "mov x20, xzr",
            "mov x21, xzr",
            "mov x22, xzr",
            "mov x23, xzr",
            "mov x24, xzr",
            "mov x25, xzr",
            "mov x26, xzr",
            "mov x27, xzr",
            "mov x28, xzr",
            "mov x29, xzr",
            "mov x30, xzr",
            "isb",
            "eret",
            pc = in(reg) entry_pc,
            sp = in(reg) user_sp,
            arg_val = in(reg) arg,
            options(noreturn)
        );
    }
}

/// # Safety
/// `ptr` must be null or point to a 16-byte-aligned 512-byte writable FXSAVE buffer.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_fxsave(ptr: *mut u8) {
    if !ptr.is_null() && (ptr as usize & 0xF) == 0 {
        asm!("fxsave64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    }
}

/// # Safety
/// `ptr` must be null or point to a 16-byte-aligned 512-byte readable FXRSTOR buffer.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub unsafe extern "C" fn hr_fxrstor(ptr: *const u8) {
    if !ptr.is_null() && (ptr as usize & 0xF) == 0 {
        asm!("fxrstor64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    }
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_fxsave(_ptr: *mut u8) {}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_fxrstor(_ptr: *const u8) {}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn clone_kernel_pd_locked(k_pd: *const u64) -> Option<u64> {
    let user_pd = hr_buddy_alloc(0, 0) as u64;
    if user_pd == 0 {
        return None;
    }
    let user_pd_ptr = user_pd as *mut u64;
    for pd_idx in 0..512usize {
        let k_pde = core::ptr::read_volatile(k_pd.add(pd_idx));
        if (k_pde & PTE_PRESENT) == 0 {
            continue;
        }
        if (k_pde & PTE_HUGE) != 0 {
            core::ptr::write_volatile(user_pd_ptr.add(pd_idx), k_pde & !PTE_USER);
            continue;
        }
        let user_pt = hr_buddy_alloc(0, 0) as u64;
        if user_pt == 0 {
            for cleanup_idx in 0..pd_idx {
                let prev_pde = core::ptr::read_volatile(user_pd_ptr.add(cleanup_idx));
                if (prev_pde & PTE_PRESENT) != 0 && (prev_pde & PTE_HUGE) == 0 {
                    let pt_phys = prev_pde & PHYS_ADDR_MASK;
                    if is_buddy_managed_addr(pt_phys) {
                        hr_buddy_free(0, pt_phys as i64, 0);
                    }
                }
            }
            hr_buddy_free(0, user_pd as i64, 0);
            return None;
        }
        let k_pt = (k_pde & PHYS_ADDR_MASK) as *const u64;
        let user_pt_ptr = user_pt as *mut u64;
        for pt_idx in 0..512usize {
            let k_pte = core::ptr::read_volatile(k_pt.add(pt_idx));
            core::ptr::write_volatile(
                user_pt_ptr.add(pt_idx),
                k_pte & !(PTE_USER | PTE_SW_COMMITTED),
            );
        }
        core::ptr::write_volatile(
            user_pd_ptr.add(pd_idx),
            (user_pt & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
        );
    }
    Some(user_pd)
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn clone_kernel_low4g_pdpt_locked(k_pdpt: *const u64) -> Option<u64> {
    let user_pdpt = hr_buddy_alloc(0, 0) as u64;
    if user_pdpt == 0 {
        return None;
    }
    let user_pdpt_ptr = user_pdpt as *mut u64;

    for pdp_idx in 0..4usize {
        let k_pdpte = core::ptr::read_volatile(k_pdpt.add(pdp_idx));
        if (k_pdpte & PTE_PRESENT) == 0 {
            continue;
        }
        if (k_pdpte & PTE_HUGE) != 0 {
            core::ptr::write_volatile(user_pdpt_ptr.add(pdp_idx), k_pdpte & !PTE_USER);
            continue;
        }
        let k_pd = (k_pdpte & PHYS_ADDR_MASK) as *const u64;
        let Some(user_pd) = clone_kernel_pd_locked(k_pd) else {
            for prev_idx in 0..pdp_idx {
                let prev_pdpte = core::ptr::read_volatile(user_pdpt_ptr.add(prev_idx));
                if (prev_pdpte & PTE_PRESENT) != 0 && (prev_pdpte & PTE_HUGE) == 0 {
                    let pd_phys = prev_pdpte & PHYS_ADDR_MASK;
                    let pd_ptr = pd_phys as *mut u64;
                    for j in 0..512usize {
                        let pde = core::ptr::read_volatile(pd_ptr.add(j));
                        if (pde & PTE_PRESENT) != 0 && (pde & PTE_HUGE) == 0 {
                            let pt_phys = pde & PHYS_ADDR_MASK;
                            if is_buddy_managed_addr(pt_phys) {
                                hr_buddy_free(0, pt_phys as i64, 0);
                            }
                        }
                    }
                    if is_buddy_managed_addr(pd_phys) {
                        hr_buddy_free(0, pd_phys as i64, 0);
                    }
                }
            }
            hr_buddy_free(0, user_pdpt as i64, 0);
            return None;
        };
        core::ptr::write_volatile(
            user_pdpt_ptr.add(pdp_idx),
            (user_pd & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
        );
    }
    // Share supervisor-only static high-MMIO (>4 GiB PCI BAR) page directories without PTE_USER.
    for pdp_idx in 4..512usize {
        let k_pdpte = core::ptr::read_volatile(k_pdpt.add(pdp_idx));
        if (k_pdpte & PTE_PRESENT) == 0 || (k_pdpte & PTE_HUGE) != 0 {
            continue;
        }
        let pd_phys = k_pdpte & PHYS_ADDR_MASK;
        if super::mmio_dma::is_static_mmio_pd(pd_phys) {
            core::ptr::write_volatile(user_pdpt_ptr.add(pdp_idx), k_pdpte & !PTE_USER);
        }
    }
    Some(user_pdpt)
}

/// Creates an isolated Ring-3 `user_pml4` (or AArch64 `user_l1`) at `pool_base + slot * 4096`
/// (`0 <= slot < MAX_USER_PML4`) by deep-copying saved clean `KERNEL_PML4` with ZERO `PTE_USER`
/// (`AP_EL0_BIT`) bits on any supervisor/table/buddy/MMIO entry and `user_pml4[1..256] == 0`.
///
/// # Safety
/// `pool_base` must be 4 KiB-aligned and valid for `(slot + 1) * 4096` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_pml4_create(pool_base: i64, slot: i64) -> i64 {
    if pool_base <= 0
        || ((pool_base as u64) & (PAGE_SIZE - 1)) != 0
        || slot < 0
        || (slot as usize) >= MAX_USER_PML4
    {
        return 0;
    }
    let Some(byte_off) = (slot as u64).checked_mul(PAGE_SIZE) else {
        return 0;
    };
    let Some(pml4_addr) = (pool_base as u64).checked_add(byte_off) else {
        return 0;
    };
    let pml4 = pml4_addr as *mut u64;
    for i in 0..512usize {
        core::ptr::write_volatile(pml4.add(i), 0);
    }

    let kernel_pml4_addr = clean_kernel_pml4();
    if kernel_pml4_addr == 0 {
        return pml4_addr as i64;
    }

    let lock_flags = pt_spin_lock();
    let kernel_pml4 = kernel_pml4_addr as *const u64;

    #[cfg(target_arch = "aarch64")]
    {
        // Copy L1[0..4] (0..4 GiB EL1-only Device + RAM identity map) clearing any EL0 AP bits;
        // L1[4..512] stay zero for clean EL0 mappings (e.g. L1[256] = 0x0000_0040_0000_0000).
        for l1_idx in 0..4usize {
            let k_l1e = core::ptr::read_volatile(kernel_pml4.add(l1_idx));
            if (k_l1e & AA64_DESC_VALID) == 0 {
                continue;
            }
            if (k_l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                core::ptr::write_volatile(pml4.add(l1_idx), k_l1e & !AA64_AP_EL0_BIT);
            } else {
                // Keep static kernel L2/L3 tables referenced read/write for EL1 only (AP[1]==0).
                core::ptr::write_volatile(pml4.add(l1_idx), k_l1e);
            }
        }
        let mmio_l1_idx = super::mmio_dma::AARCH64_MMIO_L1_IDX;
        let k_mmio_l1e = core::ptr::read_volatile(kernel_pml4.add(mmio_l1_idx));
        if (k_mmio_l1e & AA64_DESC_VALID) != 0 {
            let clean = if (k_mmio_l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                k_mmio_l1e & !AA64_AP_EL0_BIT
            } else {
                k_mmio_l1e
            };
            core::ptr::write_volatile(pml4.add(mmio_l1_idx), clean);
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let k_pml4e0 = core::ptr::read_volatile(kernel_pml4);
        if (k_pml4e0 & PTE_PRESENT) != 0 {
            let k_pdpt = (k_pml4e0 & PHYS_ADDR_MASK) as *const u64;
            let Some(user_pdpt) = clone_kernel_low4g_pdpt_locked(k_pdpt) else {
                pt_spin_unlock(lock_flags);
                return 0;
            };
            core::sync::atomic::fence(Ordering::Release);
            // Keep PTE_USER == 0 on PML4[0] until/unless a user page is explicitly mapped in PML4[0].
            core::ptr::write_volatile(
                pml4,
                (user_pdpt & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
            );
        }
        let mmio_idx = super::mmio_dma::MMIO_HIGHER_HALF_PML4_IDX;
        let k_mmio = core::ptr::read_volatile(kernel_pml4.add(mmio_idx));
        if (k_mmio & PTE_PRESENT) != 0 {
            core::ptr::write_volatile(pml4.add(mmio_idx), k_mmio & !PTE_USER);
        }

        for i in 256..512usize {
            let entry = core::ptr::read_volatile(kernel_pml4.add(i));
            if entry != 0 {
                core::ptr::write_volatile(pml4.add(i), entry & !PTE_USER);
            }
        }
    }

    register_live_user_pml4_locked(pml4_addr);
    pt_spin_unlock(lock_flags);
    pml4_addr as i64
}

struct DeferredFreeBatch {
    frames: [u64; DESTROY_FREE_BATCH],
    len: usize,
    buddy_meta: i64,
}

impl DeferredFreeBatch {
    const fn new(buddy_meta: i64) -> Self {
        Self {
            frames: [0; DESTROY_FREE_BATCH],
            len: 0,
            buddy_meta,
        }
    }

    unsafe fn push(&mut self, phys: u64, lock_flags: &mut u64) {
        if !is_buddy_managed_addr(phys) {
            return;
        }
        self.frames[self.len] = phys;
        self.len += 1;
        if self.len == DESTROY_FREE_BATCH {
            pt_spin_unlock(*lock_flags);
            self.flush_unlocked();
            *lock_flags = pt_spin_lock();
        }
    }

    unsafe fn flush_unlocked(&mut self) {
        if self.len == 0 {
            return;
        }
        if count_online_cpus() > 1 {
            hr_ap_ipi_shootdown(0);
        }
        for i in 0..self.len {
            hr_buddy_free(self.buddy_meta, self.frames[i] as i64, 0);
        }
        self.len = 0;
    }
}

/// Tears down a Ring-3 `user_pml4` (or AArch64 `user_l1`), shooting down SMP TLBs before freeing
/// cloned page-table frames and user frames, releasing `W^X` counts, and honoring `MEM_FRAME_REFCOUNT`.
///
/// # Safety
/// `pml4` must be `0` or point to a valid 4 KiB root table distinct from active `CR3` and `KERNEL_PML4`.
#[no_mangle]
pub unsafe extern "C" fn hr_pml4_destroy(pml4: i64, buddy_meta: i64) {
    let target_phys = (pml4 as u64) & PHYS_ADDR_MASK;
    let active_phys = (hr_get_active_pml4() as u64) & PHYS_ADDR_MASK;
    let kernel_phys = KERNEL_PML4.load(Ordering::Acquire) & PHYS_ADDR_MASK;
    if pml4 <= 0 || target_phys == 0 || target_phys == active_phys || target_phys == kernel_phys {
        return;
    }

    let mut batch = DeferredFreeBatch::new(buddy_meta);
    let mut lock_flags = pt_spin_lock();
    unregister_live_user_pml4_locked(target_phys);
    #[cfg(target_arch = "x86_64")]
    {
        let kpti_phys = super::kpti::take_kpti_for_user_pml4_locked(target_phys);
        if kpti_phys != 0 {
            super::kpti::release_kpti_shadow_tables_with(kpti_phys, |frame| {
                batch.push(frame, &mut lock_flags);
            });
        }
    }
    let pml4_table = target_phys as *mut u64;

    #[cfg(target_arch = "aarch64")]
    {
        // Only tear down user L1[4..512] (L1[0..4] borrow static kernel identity tables).
        for l1_idx in 4..512usize {
            let l1e = core::ptr::read_volatile(pml4_table.add(l1_idx));
            if (l1e & AA64_DESC_VALID) == 0 || (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                core::ptr::write_volatile(pml4_table.add(l1_idx), 0);
                continue;
            }
            core::ptr::write_volatile(pml4_table.add(l1_idx), 0);
            let l2_phys = l1e & AA64_PHYS_MASK;
            if super::mmio_dma::is_static_mmio_pd(l2_phys) {
                continue;
            }
            let l2_table = l2_phys as *mut u64;
            for l2_idx in 0..512usize {
                let l2e = core::ptr::read_volatile(l2_table.add(l2_idx));
                core::ptr::write_volatile(l2_table.add(l2_idx), 0);
                if (l2e & AA64_DESC_VALID) == 0 || (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                    continue;
                }
                let l3_phys = l2e & AA64_PHYS_MASK;
                let l3_table = l3_phys as *mut u64;
                for l3_idx in 0..512usize {
                    let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
                    if l3e == 0 {
                        continue;
                    }
                    core::ptr::write_volatile(l3_table.add(l3_idx), 0);
                    let va =
                        ((l1_idx as u64) << 30) | ((l2_idx as u64) << 21) | ((l3_idx as u64) << 12);
                    let phys = l3e & AA64_PHYS_MASK;
                    let valid = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
                    let was_w = valid && (l3e & AA64_AP_RO_BIT) == 0;
                    let was_x = valid && ((l3e & AA64_UXN) == 0 || (l3e & AA64_PXN) == 0);
                    let _wx_released =
                        release_unmapped_pte_wx_locked(pml4_table, va, phys, was_w, was_x);
                    if (valid || (l3e & (AA64_SW_COMMITTED | AA64_SW_PROT_NONE)) != 0)
                        && (l3e & AA64_SW_GUARD) == 0
                        && (is_buddy_managed_addr(phys) || is_low4g_buddy_phys(phys))
                        && release_frame_ref_should_free(phys)
                    {
                        let _alias_restored =
                            restore_buddy_alias_writable_or_count(pml4_table, phys);
                        batch.push(phys, &mut lock_flags);
                    }
                }
                batch.push(l3_phys, &mut lock_flags);
            }
            batch.push(l2_phys, &mut lock_flags);
        }
        for l1_idx in 0..4usize {
            core::ptr::write_volatile(pml4_table.add(l1_idx), 0);
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for pml4_idx in 0..256usize {
            let pml4_entry = core::ptr::read_volatile(pml4_table.add(pml4_idx));
            if (pml4_entry & PTE_PRESENT) == 0 {
                continue;
            }
            core::ptr::write_volatile(pml4_table.add(pml4_idx), 0);
            let pdp_phys = pml4_entry & PHYS_ADDR_MASK;
            let pdp_table = pdp_phys as *mut u64;
            for pdp_idx in 0..512usize {
                let pdp_entry = core::ptr::read_volatile(pdp_table.add(pdp_idx));
                core::ptr::write_volatile(pdp_table.add(pdp_idx), 0);
                if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
                    continue;
                }
                let pd_phys = pdp_entry & PHYS_ADDR_MASK;
                if pml4_idx == 0 && super::mmio_dma::is_static_mmio_pd(pd_phys) {
                    continue;
                }
                let pd_table = pd_phys as *mut u64;
                for pd_idx in 0..512usize {
                    let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
                    core::ptr::write_volatile(pd_table.add(pd_idx), 0);
                    if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
                        continue;
                    }
                    let pt_phys = pd_entry & PHYS_ADDR_MASK;
                    let pt_table = pt_phys as *mut u64;
                    for pt_idx in 0..512usize {
                        let pt_entry = core::ptr::read_volatile(pt_table.add(pt_idx));
                        if pt_entry == 0 {
                            continue;
                        }
                        core::ptr::write_volatile(pt_table.add(pt_idx), 0);
                        let user_owned =
                            pml4_idx != 0 || (pt_entry & (PTE_USER | PTE_SW_COMMITTED)) != 0;
                        if !user_owned {
                            continue;
                        }
                        let va = ((pml4_idx as u64) << 39)
                            | ((pdp_idx as u64) << 30)
                            | ((pd_idx as u64) << 21)
                            | ((pt_idx as u64) << 12);
                        let phys_frame = pt_entry & PHYS_ADDR_MASK;
                        let was_p = (pt_entry & PTE_PRESENT) != 0;
                        let was_w = was_p && (pt_entry & PTE_WRITABLE) != 0;
                        let was_x = was_p && (pt_entry & PTE_NX) == 0;
                        let _wx_released = release_unmapped_pte_wx_locked(
                            pml4_table,
                            phys_frame.min(va).max(va),
                            phys_frame,
                            was_w,
                            was_x,
                        );
                        let has_owned_frame = was_p
                            || (pt_entry & (PTE_SW_COMMITTED | PTE_PROT_NONE)) != 0
                            || ((pt_entry & PTE_SW_GUARD) != 0 && (pt_entry & PTE_USER) != 0);
                        let tracked =
                            is_buddy_managed_addr(phys_frame) || is_low4g_buddy_phys(phys_frame);
                        if has_owned_frame && tracked && release_frame_ref_should_free(phys_frame) {
                            let _alias_restored =
                                restore_buddy_alias_writable_or_count(pml4_table, phys_frame);
                            batch.push(phys_frame, &mut lock_flags);
                        }
                    }
                    batch.push(pt_phys, &mut lock_flags);
                }
                batch.push(pd_phys, &mut lock_flags);
            }
            batch.push(pdp_phys, &mut lock_flags);
        }
    }

    bump_vma_mutation_epoch();
    pt_spin_unlock(lock_flags);
    batch.flush_unlocked();
}

#[cfg(all(test, target_arch = "x86_64"))]
mod kpti_sync_tests {
    extern crate std;

    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::paging::{
        hr_page_get_pte, hr_page_map, hr_page_unmap, hr_paging_init, hr_switch_cr3, kpti,
        reset_buddy_for_test_with_cap, PAGING_TEST_LOCK,
    };

    struct Pml4KptiTestGuard;
    impl Pml4KptiTestGuard {
        fn acquire() -> Self {
            while PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }
    impl Drop for Pml4KptiTestGuard {
        fn drop(&mut self) {
            unsafe {
                let local = crate::cpu_local::current_cpu_local_ptr();
                core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
                core::ptr::write_volatile(&raw mut (*local).kernel_cr3, 0);
            }
            kpti::reset_kpti_for_test();
            PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    unsafe fn setup_mock_kernel_pml4() -> i64 {
        let pml4 = hr_buddy_alloc(0, 0) as u64;
        let pdpt = hr_buddy_alloc(0, 0) as u64;
        core::ptr::write_volatile(pml4 as *mut u64, (pdpt & PHYS_ADDR_MASK) | 0x3);
        for pdp_idx in 0..4usize {
            let pd = hr_buddy_alloc(0, 0) as u64;
            for i in 0..512usize {
                let phys = ((pdp_idx as u64) << 30) + ((i as u64) << 21);
                let flags = if pdp_idx == 0 && i == 0 {
                    PTE_PRESENT | PTE_HUGE
                } else {
                    PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX
                };
                core::ptr::write_volatile((pd as *mut u64).add(i), phys | flags);
            }
            core::ptr::write_volatile((pdpt as *mut u64).add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        }
        hr_paging_init(pml4 as i64);
        hr_switch_cr3(pml4 as i64);
        pml4 as i64
    }

    #[test]
    fn test_hr_switch_cr3_keeps_user_kpti_cr3_synced_across_kernel_and_ab_switches() {
        let _guard = Pml4KptiTestGuard::acquire();
        unsafe {
            reset_buddy_for_test_with_cap(None);
            let k_pml4 = setup_mock_kernel_pml4();
            assert!(kpti::init_kpti_boot());

            let pool_a = hr_buddy_alloc(0, 0);
            let pool_b = hr_buddy_alloc(0, 0);
            let u_pml4_a = hr_pml4_create(pool_a, 0);
            let u_pml4_b = hr_pml4_create(pool_b, 0);
            assert_ne!(u_pml4_a, 0);
            assert_ne!(u_pml4_b, 0);

            let f_a = hr_buddy_alloc(0, 0);
            let f_b = hr_buddy_alloc(0, 0);
            assert_eq!(
                hr_page_map(u_pml4_a, 0x6000_0000, f_a, (PTE_USER | PTE_NX) as i64, 0),
                0
            );
            assert_eq!(
                hr_page_map(u_pml4_b, 0x6000_0000, f_b, (PTE_USER | PTE_NX) as i64, 0),
                0
            );

            let local = crate::cpu_local::current_cpu_local_ptr();

            // 1. Switching to user_A must bind user_kpti_cr3 = kpti_A.
            hr_switch_cr3(u_pml4_a);
            let kpti_a = core::ptr::read_volatile(&raw const (*local).user_kpti_cr3);
            assert_ne!(kpti_a, 0);
            assert_ne!(kpti_a, u_pml4_a as u64);
            assert_eq!(
                core::ptr::read_volatile(&raw const (*local).kernel_cr3),
                u_pml4_a as u64
            );

            // 2. Switching user_A -> KERNEL_PML4 clears user_kpti_cr3 to 0.
            hr_switch_cr3(k_pml4);
            assert_eq!(
                core::ptr::read_volatile(&raw const (*local).user_kpti_cr3),
                0
            );

            // 3. Switching KERNEL_PML4 -> user_A MUST restore user_kpti_cr3 = kpti_A (never 0!).
            hr_switch_cr3(u_pml4_a);
            assert_eq!(
                core::ptr::read_volatile(&raw const (*local).user_kpti_cr3),
                kpti_a
            );

            // 4. Switching user_A -> user_B MUST switch user_kpti_cr3 to kpti_B (never stale kpti_A!).
            hr_switch_cr3(u_pml4_b);
            let kpti_b = core::ptr::read_volatile(&raw const (*local).user_kpti_cr3);
            assert_ne!(kpti_b, 0);
            assert_ne!(kpti_b, kpti_a);
            assert_eq!(kpti_b, kpti::lookup_kpti_for_user_pml4(u_pml4_b as u64));

            // 5. Syscall-exit sync recovers if user_kpti_cr3 was cleared or mismatched.
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
            kpti::sync_current_cpu_kpti_if_stale();
            assert_eq!(
                core::ptr::read_volatile(&raw const (*local).user_kpti_cr3),
                kpti_b
            );
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, kpti_a);
            kpti::sync_current_cpu_kpti_if_stale();
            assert_eq!(
                core::ptr::read_volatile(&raw const (*local).user_kpti_cr3),
                kpti_b
            );

            // 6. Clean teardown switches back to kernel PML4 and frees both address spaces.
            hr_switch_cr3(k_pml4);
            hr_pml4_destroy(u_pml4_a, 0);
            hr_pml4_destroy(u_pml4_b, 0);
            hr_buddy_free(0, pool_a, 0);
            hr_buddy_free(0, pool_b, 0);
        }
    }

    #[test]
    fn test_kpti_diff_sync_never_zeros_live_untouched_user_leaf_under_concurrent_readers() {
        let _guard = Pml4KptiTestGuard::acquire();
        unsafe {
            reset_buddy_for_test_with_cap(None);
            let k_pml4 = setup_mock_kernel_pml4();
            assert!(kpti::init_kpti_boot());

            let pool = hr_buddy_alloc(0, 0);
            let u_pml4 = hr_pml4_create(pool, 0);
            assert_ne!(u_pml4, 0);

            let untouched_va: u64 = 0x6000_0000;
            let sibling_va: u64 = 0x6000_1000;
            let f_untouched = hr_buddy_alloc(0, 0);
            let f_sibling = hr_buddy_alloc(0, 0);
            assert_eq!(
                hr_page_map(
                    u_pml4,
                    untouched_va as i64,
                    f_untouched,
                    (PTE_USER | PTE_NX) as i64,
                    0,
                ),
                0
            );
            assert_eq!(
                hr_page_map(
                    u_pml4,
                    sibling_va as i64,
                    f_sibling,
                    (PTE_USER | PTE_WRITABLE | PTE_NX) as i64,
                    0,
                ),
                0
            );

            let kpti_cr3 = kpti::ensure_kpti_user_pml4(u_pml4 as u64);
            assert_ne!(kpti_cr3, 0);
            hr_switch_cr3(u_pml4);

            let running = std::sync::Arc::new(AtomicBool::new(true));
            let samples = std::sync::Arc::new(AtomicUsize::new(0));
            let missing_present = std::sync::Arc::new(AtomicUsize::new(0));

            let r_run = std::sync::Arc::clone(&running);
            let r_samples = std::sync::Arc::clone(&samples);
            let r_missing = std::sync::Arc::clone(&missing_present);
            let reader_kpti = kpti_cr3 as i64;

            let reader = std::thread::spawn(move || {
                while r_run.load(Ordering::Acquire) {
                    let pte = hr_page_get_pte(reader_kpti, untouched_va);
                    r_samples.fetch_add(1, Ordering::Relaxed);
                    if (pte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
                        r_missing.fetch_add(1, Ordering::Relaxed);
                    }
                    kpti::sync_current_cpu_kpti_if_stale();
                }
            });

            // Wait for reader to start sampling, then mutate sibling page in the same PT 400 times.
            while samples.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            for _ in 0..400usize {
                hr_page_unmap(u_pml4, sibling_va);
                assert_eq!(
                    hr_page_get_pte(kpti_cr3 as i64, sibling_va) & PTE_PRESENT,
                    0
                );
                assert_eq!(
                    hr_page_map(
                        u_pml4,
                        sibling_va as i64,
                        f_sibling,
                        (PTE_USER | PTE_WRITABLE | PTE_NX) as i64,
                        0,
                    ),
                    0
                );
                assert_ne!(
                    hr_page_get_pte(kpti_cr3 as i64, sibling_va) & (PTE_PRESENT | PTE_USER),
                    0
                );
            }

            running.store(false, Ordering::Release);
            match reader.join() {
                Ok(()) => {}
                Err(err) => panic!("KPTI concurrent reader thread panicked: {err:?}"),
            }

            assert!(samples.load(Ordering::Acquire) > 0);
            assert_eq!(
                missing_present.load(Ordering::Acquire),
                0,
                "untouched PTE_USER leaf must never transiently lose PTE_PRESENT during KPTI sync"
            );

            // Final unmap of sibling leaves untouched leaf present and removes only sibling leaf.
            hr_page_unmap(u_pml4, sibling_va);
            assert_eq!(
                hr_page_get_pte(kpti_cr3 as i64, sibling_va) & PTE_PRESENT,
                0
            );
            assert_eq!(
                hr_page_get_pte(kpti_cr3 as i64, untouched_va) & (PTE_PRESENT | PTE_USER),
                PTE_PRESENT | PTE_USER
            );

            hr_switch_cr3(k_pml4);
            hr_pml4_destroy(u_pml4, 0);
            hr_buddy_free(0, f_sibling, 0);
            hr_buddy_free(0, pool, 0);
        }
    }
}
