//! Validated SMAP-bracketed user copy primitives (`hr_copy_from_user`, `hr_copy_to_user`) and
//! live hardware-isolated Ring-3 / EL0t process blob execution (`hr_ring3_run_blob`).

#[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
use core::arch::naked_asm;

#[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
use libhr_common::kernel_layout::ABI_HROS_MICROKERNEL;
#[cfg(not(target_arch = "aarch64"))]
use libhr_common::kernel_layout::{KERNEL_TABLE_WINDOW_END, KERNEL_TABLE_WINDOW_START};
use libhr_common::{
    kernel_layout::{
        RING3_BLOB_CODE_BASE, RING3_BLOB_DATA_BASE, RING3_BLOB_STACK_BASE, RING3_BLOB_STACK_SIZE,
    },
    syscall::{EFAULT, EINVAL, ENOMEM},
};

#[cfg(target_arch = "aarch64")]
use super::alias_wx::{
    is_aarch64_l3_user_accessible, AA64_AF, AA64_AP_EL0_BIT, AA64_AP_RO_BIT, AA64_DESC_BLOCK,
    AA64_DESC_TYPE_MASK, AA64_DESC_VALID, AA64_PHYS_MASK,
};
#[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
use super::MAX_SMP_CPUS;
use super::{
    hr_buddy_alloc, hr_buddy_free, hr_get_active_pml4, hr_page_map, hr_pml4_create,
    hr_pml4_destroy, is_canonical_lower_range, pt_spin_lock, pt_spin_unlock, PAGE_SIZE,
    PHYS_ADDR_MASK, PTE_NX, PTE_USER, PTE_WRITABLE,
};
#[cfg(not(target_arch = "aarch64"))]
use super::{BUDDY_PHYS_BASE, BUDDY_PHYS_END, PTE_HUGE, PTE_PRESENT, PTE_PROT_NONE, PTE_SW_GUARD};

#[cfg(not(target_arch = "aarch64"))]
const MMIO_AND_BOOT_STACK_BASE: u64 = 0xBD00_0000;
const LOW_4GIB_LIMIT: u64 = 0x1_0000_0000;

/// Maximum code or data blob size per `hr_ring3_run_blob` invocation (256 KiB = 64 pages).
pub const MAX_RING3_BLOB_PAGES: usize = 64;
pub const MAX_RING3_BLOB_BYTES: usize = MAX_RING3_BLOB_PAGES * (PAGE_SIZE as usize);
const STACK_PAGES: usize = RING3_BLOB_STACK_SIZE / (PAGE_SIZE as usize);

// ─── Per-CPU Supervisor Setjmp/Longjmp for `hr_ring3_run_blob` ──────────────

#[cfg(all(not(test), target_arch = "x86_64"))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub(super) struct BlobSupervisorJmpBuf {
    pub(super) words: [u64; 8], // rbx, rbp, r12, r13, r14, r15, rsp, rip
}

#[cfg(all(not(test), target_arch = "aarch64"))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub(super) struct BlobSupervisorJmpBuf {
    pub(super) words: [u64; 22], // x19..x30 (12), sp (1), pad (1), d8..d15 (8)
}

#[cfg(all(not(test), target_arch = "x86_64"))]
pub(super) static mut BLOB_JMP_BUFS: [BlobSupervisorJmpBuf; MAX_SMP_CPUS] =
    [BlobSupervisorJmpBuf { words: [0; 8] }; MAX_SMP_CPUS];

#[cfg(all(not(test), target_arch = "aarch64"))]
pub(super) static mut BLOB_JMP_BUFS: [BlobSupervisorJmpBuf; MAX_SMP_CPUS] =
    [BlobSupervisorJmpBuf { words: [0; 22] }; MAX_SMP_CPUS];

#[cfg(all(not(test), target_arch = "aarch64"))]
#[repr(C, align(4096))]
pub(super) struct Aarch64GuardedBlobStack {
    pub(super) _guard: [u8; 4096],
    pub(super) data: [u8; 32768],
}

#[cfg(all(not(test), target_arch = "aarch64"))]
pub(super) static mut AARCH64_BLOB_KSTACK: Aarch64GuardedBlobStack = Aarch64GuardedBlobStack {
    _guard: [0; 4096],
    data: [0; 32768],
};

#[cfg(all(not(test), target_arch = "x86_64"))]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn blob_supervisor_setjmp(buf: *mut BlobSupervisorJmpBuf) -> i32 {
    naked_asm!(
        "mov [rdi + 0], rbx",
        "mov [rdi + 8], rbp",
        "mov [rdi + 16], r12",
        "mov [rdi + 24], r13",
        "mov [rdi + 32], r14",
        "mov [rdi + 40], r15",
        "lea rax, [rsp + 8]",
        "mov [rdi + 48], rax",
        "mov rax, [rsp]",
        "mov [rdi + 56], rax",
        "xor eax, eax",
        "ret",
    );
}

#[cfg(all(not(test), target_arch = "x86_64"))]
#[unsafe(naked)]
unsafe extern "C" fn blob_supervisor_longjmp(buf: *const BlobSupervisorJmpBuf) -> ! {
    naked_asm!(
        "cli",
        "mov rbx, [rdi + 0]",
        "mov rbp, [rdi + 8]",
        "mov r12, [rdi + 16]",
        "mov r13, [rdi + 24]",
        "mov r14, [rdi + 32]",
        "mov r15, [rdi + 40]",
        "mov rsp, [rdi + 48]",
        "mov eax, 1",
        "jmp qword ptr [rdi + 56]",
    );
}

#[cfg(all(not(test), target_arch = "aarch64"))]
#[unsafe(naked)]
pub(super) unsafe extern "C" fn blob_supervisor_setjmp(buf: *mut BlobSupervisorJmpBuf) -> i32 {
    naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x1, sp",
        "stp x1, xzr, [x0, #96]",
        "stp d8,  d9,  [x0, #112]",
        "stp d10, d11, [x0, #128]",
        "stp d12, d13, [x0, #144]",
        "stp d14, d15, [x0, #160]",
        "mov w0, #0",
        "ret",
    );
}

#[cfg(all(not(test), target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn blob_supervisor_longjmp(buf: *const BlobSupervisorJmpBuf) -> ! {
    naked_asm!(
        "msr daifset, #0xf",
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldr x1, [x0, #96]",
        "mov sp, x1",
        "ldp d8,  d9,  [x0, #112]",
        "ldp d10, d11, [x0, #128]",
        "ldp d12, d13, [x0, #144]",
        "ldp d14, d15, [x0, #160]",
        "mov w0, #1",
        "ret",
    );
}

/// Unwinds an active `hr_ring3_run_blob` execution back to its saved Ring-0/EL1 supervisor frame.
pub(crate) unsafe fn ring3_blob_exit_unwind(exit_code: i64, faulted: bool) -> ! {
    let local = crate::cpu_local::current_cpu_local_ptr();
    core::ptr::write_volatile(&raw mut (*local).blob_exit_code, exit_code);
    core::ptr::write_volatile(&raw mut (*local).blob_faulted, u64::from(faulted));
    core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 0);
    core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);

    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        let kfs = core::ptr::read_volatile(&raw const (*local).kernel_fs_base);
        if kfs != 0 {
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, kfs);
        }
        let cpu = crate::cpu_local::current_cpu_id();
        blob_supervisor_longjmp((&raw const BLOB_JMP_BUFS[cpu]).cast());
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        let cpu = crate::cpu_local::current_cpu_id();
        blob_supervisor_longjmp((&raw const BLOB_JMP_BUFS[cpu]).cast());
    }
    #[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    loop {
        core::hint::spin_loop();
    }
}

// ─── `hr_copy_from_user` & `hr_copy_to_user` ────────────────────────────────

#[inline]
const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && a_end > b_start
}

/// Rejects any user range touching `< 0x1000`, the microkernel table window (`[8 MiB..26 MiB)`),
/// the buddy direct-map window (`[0x7000_0000..0x9000_0000)`), boot-stack/MMIO
/// (`[0xBD00_0000..0x1_0000_0000)`), static kernel `GuardedStack` spans, or (on `aarch64`) the
/// entire `L1[0..4]` Device MMIO (`[0..0x4000_0000)`) and EL1 kernel/RAM identity window
/// (`[0x4000_0000..0x1_0000_0000)`).
fn overlaps_supervisor_window(u_start: u64, u_end: u64) -> bool {
    if u_start < PAGE_SIZE {
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // On AArch64 (`boot/boot_aarch64.s`), L1[0] maps Device-nGnRnE MMIO (GICv2, PL011, VirtIO,
        // PCIe) and L1[1..4] identity-map translated MEM_* tables, ramfb, kernel image/stack/heap,
        // and the buddy pool (`0x0000_0000..0x1_0000_0000`); user mappings live in L1[4..512].
        if u_start < LOW_4GIB_LIMIT {
            return true;
        }
        #[cfg(not(test))]
        {
            let ks = (&raw const AARCH64_BLOB_KSTACK) as *const u8 as u64;
            let ke = ks + core::mem::size_of::<Aarch64GuardedBlobStack>() as u64;
            if u_start == u_end {
                if (ks..ke).contains(&u_start) {
                    return true;
                }
            } else if ranges_overlap(u_start, u_end, ks, ke) {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let ktw_s = KERNEL_TABLE_WINDOW_START as u64;
        let ktw_e = KERNEL_TABLE_WINDOW_END as u64;
        if u_start == u_end {
            if (ktw_s..ktw_e).contains(&u_start)
                || (BUDDY_PHYS_BASE..BUDDY_PHYS_END).contains(&u_start)
                || (MMIO_AND_BOOT_STACK_BASE..LOW_4GIB_LIMIT).contains(&u_start)
            {
                return true;
            }
            #[cfg(target_arch = "x86_64")]
            for (gs, ge) in crate::gdt::kernel_guarded_stack_spans() {
                if (gs..ge).contains(&u_start) {
                    return true;
                }
            }
            return false;
        }
        if ranges_overlap(u_start, u_end, ktw_s, ktw_e)
            || ranges_overlap(u_start, u_end, BUDDY_PHYS_BASE, BUDDY_PHYS_END)
            || ranges_overlap(u_start, u_end, MMIO_AND_BOOT_STACK_BASE, LOW_4GIB_LIMIT)
        {
            return true;
        }
        #[cfg(target_arch = "x86_64")]
        for (gs, ge) in crate::gdt::kernel_guarded_stack_spans() {
            if ranges_overlap(u_start, u_end, gs, ge) {
                return true;
            }
        }
        false
    }
}

/// Walks all paging levels under `PT_LOCK` for a single 4 KiB user page `page_va`, validating
/// `PTE_PRESENT | PTE_USER` (and `PTE_WRITABLE` when `need_write`) at EVERY level and returning
/// the translated 4 KiB physical frame base address.
unsafe fn translate_validated_user_4k_locked(
    pml4_ro: *const u64,
    page_va: u64,
    need_write: bool,
) -> Option<u64> {
    if page_va < PAGE_SIZE {
        return None;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let l1e = core::ptr::read_volatile(pml4_ro.add(((page_va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_VALID) == 0 {
            return None;
        }
        if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            if (l1e & (AA64_AF | AA64_AP_EL0_BIT)) != (AA64_AF | AA64_AP_EL0_BIT)
                || (need_write && (l1e & AA64_AP_RO_BIT) != 0)
            {
                return None;
            }
            return Some((l1e & 0x0000_FFFF_C000_0000) + (page_va & 0x3FFF_F000));
        }
        let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(((page_va >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_VALID) == 0 {
            return None;
        }
        if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            if (l2e & (AA64_AF | AA64_AP_EL0_BIT)) != (AA64_AF | AA64_AP_EL0_BIT)
                || (need_write && (l2e & AA64_AP_RO_BIT) != 0)
            {
                return None;
            }
            return Some((l2e & 0x0000_FFFF_FFE0_0000) + (page_va & 0x001F_F000));
        }
        let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
        let l3e = core::ptr::read_volatile(l3.add(((page_va >> 12) & 0x1FF) as usize));
        if !is_aarch64_l3_user_accessible(l3e, need_write) {
            return None;
        }
        return Some(l3e & AA64_PHYS_MASK);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let req = PTE_PRESENT | PTE_USER | if need_write { PTE_WRITABLE } else { 0 };
        let pml4e = core::ptr::read_volatile(pml4_ro.add(((page_va >> 39) & 0x1FF) as usize));
        if (pml4e & req) != req {
            return None;
        }
        let pdp = (pml4e & PHYS_ADDR_MASK) as *const u64;
        let pdpte = core::ptr::read_volatile(pdp.add(((page_va >> 30) & 0x1FF) as usize));
        if (pdpte & req) != req {
            return None;
        }
        if (pdpte & PTE_HUGE) != 0 {
            return Some((pdpte & 0x000F_FFFF_C000_0000) + (page_va & 0x3FFF_F000));
        }
        let pd = (pdpte & PHYS_ADDR_MASK) as *const u64;
        let pde = core::ptr::read_volatile(pd.add(((page_va >> 21) & 0x1FF) as usize));
        if (pde & req) != req {
            return None;
        }
        if (pde & PTE_HUGE) != 0 {
            return Some((pde & super::PDE_HUGE_PHYS_MASK) + (page_va & 0x001F_F000));
        }
        let pt = (pde & PHYS_ADDR_MASK) as *const u64;
        let pte = core::ptr::read_volatile(pt.add(((page_va >> 12) & 0x1FF) as usize));
        if (pte & req) != req || (pte & (PTE_SW_GUARD | PTE_PROT_NONE)) != 0 {
            return None;
        }
        Some(pte & PHYS_ADDR_MASK)
    }
}

#[inline]
unsafe fn resolve_user_copy_pml4() -> u64 {
    let explicit = crate::cpu_local::current_active_user_pml4() & PHYS_ADDR_MASK;
    if explicit != 0 {
        return explicit;
    }
    (hr_get_active_pml4() as u64) & PHYS_ADDR_MASK
}

#[inline]
unsafe fn is_pml4_live_in_hw_mmu(_pml4_phys: u64) -> bool {
    #[cfg(all(
        target_os = "none",
        not(test),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        ((crate::hw_io::hr_read_cr3() as u64) & PHYS_ADDR_MASK) == _pml4_phys
    }
    #[cfg(not(all(
        target_os = "none",
        not(test),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

unsafe fn copy_user_common(kaddr_raw: i64, uaddr_raw: i64, len: i64, to_user: bool) -> i64 {
    if len < 0 || kaddr_raw == 0 {
        return -EFAULT;
    }
    let uaddr = uaddr_raw as u64;
    let kaddr = kaddr_raw as u64;
    if uaddr < PAGE_SIZE || kaddr < PAGE_SIZE {
        return -EFAULT;
    }
    let ulen = len as u64;
    let Some(uend) = uaddr.checked_add(ulen) else {
        return -EFAULT;
    };
    let Some(kend) = kaddr.checked_add(ulen) else {
        return -EFAULT;
    };
    if !is_canonical_lower_range(uaddr, uend) || overlaps_supervisor_window(uaddr, uend) {
        return -EFAULT;
    }
    if ulen == 0 {
        return 0;
    }
    if ranges_overlap(uaddr, uend, kaddr, kend) {
        return -EFAULT;
    }

    let lock_flags = pt_spin_lock();
    let pml4_phys = resolve_user_copy_pml4();
    if pml4_phys == 0 {
        pt_spin_unlock(lock_flags);
        return -EFAULT;
    }
    let pml4_ro = pml4_phys as *const u64;

    // Validate EVERY 4 KiB page across `[uaddr, uend)` BEFORE copying a single byte (all-or-nothing!).
    let mut page_va = uaddr & !(PAGE_SIZE - 1);
    let last_page = (uend - 1) & !(PAGE_SIZE - 1);
    loop {
        if translate_validated_user_4k_locked(pml4_ro, page_va, to_user).is_none() {
            pt_spin_unlock(lock_flags);
            return -EFAULT;
        }
        if page_va >= last_page {
            break;
        }
        page_va += PAGE_SIZE;
    }

    let kbase = crate::hw_io::translate_addr(kaddr_raw);
    let Some(kbase_end) = (kbase as u64).checked_add(ulen) else {
        pt_spin_unlock(lock_flags);
        return -EFAULT;
    };
    if ranges_overlap(uaddr, uend, kbase as u64, kbase_end) {
        pt_spin_unlock(lock_flags);
        return -EFAULT;
    }

    let live_mmu = is_pml4_live_in_hw_mmu(pml4_phys);
    crate::cpu_local::hr_smap_stac();
    if live_mmu {
        let total = ulen as usize;
        if to_user {
            core::ptr::copy_nonoverlapping(kbase as *const u8, uaddr as *mut u8, total);
        } else {
            core::ptr::copy_nonoverlapping(uaddr as *const u8, kbase as *mut u8, total);
        }
    } else {
        // Cross-PML4 supervisor copy (or host unit test): walk each pre-validated 4 KiB frame.
        let mut copied = 0u64;
        while copied < ulen {
            let cur_u = uaddr + copied;
            let cur_page = cur_u & !(PAGE_SIZE - 1);
            let page_off = (cur_u & (PAGE_SIZE - 1)) as usize;
            let chunk = ((PAGE_SIZE as usize) - page_off).min((ulen - copied) as usize);
            let Some(frame_phys) = translate_validated_user_4k_locked(pml4_ro, cur_page, to_user)
            else {
                crate::cpu_local::hr_smap_clac();
                pt_spin_unlock(lock_flags);
                return -EFAULT;
            };
            let u_addr_phys = frame_phys + page_off as u64;
            let k_addr_cur = kbase as u64 + copied;
            if ranges_overlap(
                u_addr_phys,
                u_addr_phys + chunk as u64,
                k_addr_cur,
                k_addr_cur + chunk as u64,
            ) {
                crate::cpu_local::hr_smap_clac();
                pt_spin_unlock(lock_flags);
                return -EFAULT;
            }
            let u_ptr = u_addr_phys as *mut u8;
            let k_ptr = k_addr_cur as *mut u8;
            if to_user {
                core::ptr::copy_nonoverlapping(k_ptr.cast_const(), u_ptr, chunk);
            } else {
                core::ptr::copy_nonoverlapping(u_ptr.cast_const(), k_ptr, chunk);
            }
            copied += chunk as u64;
        }
    }
    crate::cpu_local::hr_smap_clac();
    pt_spin_unlock(lock_flags);
    0
}

/// Safely copies `len` bytes from Ring-3 user address `usrc` into supervisor buffer `kdst`
/// under `PT_LOCK` + `SMAP` `stac`/`clac`, validating every 4 KiB page (`PTE_PRESENT | PTE_USER`).
/// Returns `0` on success or `-14` (`-EFAULT`).
///
/// # Safety
/// When `len > 0` and `kdst != 0`, `kdst` must point to `len` writable supervisor bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_copy_from_user(kdst: i64, usrc: i64, len: i64) -> i64 {
    copy_user_common(kdst, usrc, len, false)
}

/// Safely copies `len` bytes from supervisor buffer `ksrc` into Ring-3 user address `udst`
/// under `PT_LOCK` + `SMAP` `stac`/`clac`, validating every 4 KiB page
/// (`PTE_PRESENT | PTE_USER | PTE_WRITABLE`). Returns `0` on success or `-14` (`-EFAULT`).
///
/// # Safety
/// When `len > 0` and `ksrc != 0`, `ksrc` must point to `len` readable supervisor bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_copy_to_user(udst: i64, ksrc: i64, len: i64) -> i64 {
    copy_user_common(ksrc, udst, len, true)
}

/// Computes the length (excluding NUL) of a NUL-terminated user string starting at `uaddr`,
/// bounded by `max_len`, validating each 4 KiB page (`PTE_PRESENT | PTE_USER`) under `PT_LOCK`
/// and bracketing reads with `hr_smap_stac()` / `hr_smap_clac()`.
///
/// Returns a length in `0..=max_len` (returning `max_len` if no NUL appears within `max_len`
/// mapped bytes), or `-14` (`-EFAULT`) if any accessed byte lies outside a valid mapped user page.
///
/// # Safety
/// Must be called in supervisor mode with an active or explicitly bound user page table.
#[no_mangle]
pub unsafe extern "C" fn hr_strnlen_user(uaddr: i64, max_len: i64) -> i64 {
    if max_len < 0 {
        return -EFAULT;
    }
    let start = uaddr as u64;
    if start < PAGE_SIZE
        || !is_canonical_lower_range(start, start)
        || overlaps_supervisor_window(start, start)
    {
        return -EFAULT;
    }
    let umax = max_len as u64;
    if umax == 0 {
        return 0;
    }

    let lock_flags = pt_spin_lock();
    let pml4_phys = resolve_user_copy_pml4();
    if pml4_phys == 0 {
        pt_spin_unlock(lock_flags);
        return -EFAULT;
    }
    let pml4_ro = pml4_phys as *const u64;
    let live_mmu = is_pml4_live_in_hw_mmu(pml4_phys);

    let mut scanned = 0u64;
    while scanned < umax {
        let Some(cur_u) = start.checked_add(scanned) else {
            pt_spin_unlock(lock_flags);
            return -EFAULT;
        };
        let cur_page = cur_u & !(PAGE_SIZE - 1);
        let page_off = (cur_u & (PAGE_SIZE - 1)) as usize;
        let chunk = ((PAGE_SIZE as usize) - page_off).min((umax - scanned) as usize);
        let Some(chunk_end) = cur_u.checked_add(chunk as u64) else {
            pt_spin_unlock(lock_flags);
            return -EFAULT;
        };
        if !is_canonical_lower_range(cur_u, chunk_end)
            || overlaps_supervisor_window(cur_u, chunk_end)
        {
            pt_spin_unlock(lock_flags);
            return -EFAULT;
        }
        let Some(frame_phys) = translate_validated_user_4k_locked(pml4_ro, cur_page, false) else {
            pt_spin_unlock(lock_flags);
            return -EFAULT;
        };

        let src_ptr = if live_mmu {
            cur_u as *const u8
        } else {
            (frame_phys as usize + page_off) as *const u8
        };
        crate::cpu_local::hr_smap_stac();
        for b in 0..chunk {
            if core::ptr::read_volatile(src_ptr.add(b)) == 0 {
                crate::cpu_local::hr_smap_clac();
                pt_spin_unlock(lock_flags);
                return (scanned + b as u64) as i64;
            }
        }
        crate::cpu_local::hr_smap_clac();
        scanned += chunk as u64;
    }

    pt_spin_unlock(lock_flags);
    max_len
}

// ─── Isolated Hardware Ring-3 / EL0t Process Execution (`hr_ring3_run_blob`) ───

pub(crate) struct StagedRing3Blob {
    pub pml4_frame: i64,
    pub user_pml4: i64,
    pub data_frames: [u64; MAX_RING3_BLOB_PAGES],
    pub data_pages: usize,
    pub user_rsp: u64,
}

impl StagedRing3Blob {
    pub(crate) unsafe fn copy_data_out(&self, dst_ptr: *mut u8, data_len: usize) {
        let mut copied = 0usize;
        for &frame_phys in self.data_frames.iter().take(self.data_pages) {
            if copied >= data_len {
                break;
            }
            let chunk = (PAGE_SIZE as usize).min(data_len - copied);
            core::ptr::copy_nonoverlapping(frame_phys as *const u8, dst_ptr.add(copied), chunk);
            copied += chunk;
        }
    }

    pub(crate) unsafe fn destroy(self) {
        if self.user_pml4 != 0 {
            hr_pml4_destroy(self.user_pml4, 0);
        }
        if self.pml4_frame != 0 {
            hr_buddy_free(0, self.pml4_frame, 0);
        }
    }
}

/// Installs a zero-frame non-present `PTE_SW_GUARD | PTE_NX` (`AA64_SW_GUARD`) marker at `guard_va`
/// so both hardware MMU accesses and any attempted `hr_protect_pages` remap fail closed.
pub(super) unsafe fn map_explicit_guard_slot(user_pml4: i64, guard_va: u64) {
    let lock_flags = pt_spin_lock();
    #[cfg(target_arch = "aarch64")]
    {
        let l1 = user_pml4 as *mut u64;
        match super::ensure_aa64_table_locked(l1, ((guard_va >> 30) & 0x1FF) as usize, 0).and_then(
            |l2| super::ensure_aa64_table_locked(l2, ((guard_va >> 21) & 0x1FF) as usize, 0),
        ) {
            Ok(l3) => {
                core::ptr::write_volatile(
                    l3.add(((guard_va >> 12) & 0x1FF) as usize),
                    super::alias_wx::AA64_SW_GUARD,
                );
                super::flush_tlb_page(guard_va);
            }
            Err(_alloc_err) => {
                for &b in b"[PAGING] WARN: failed to allocate AArch64 guard page table\r\n" {
                    crate::hw_io::serial_putchar(b);
                }
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let pml4 = user_pml4 as *mut u64;
        if let Some(pt) = ensure_guard_pt_locked(pml4, guard_va) {
            core::ptr::write_volatile(
                pt.add(((guard_va >> 12) & 0x1FF) as usize),
                PTE_SW_GUARD | PTE_NX,
            );
            super::flush_tlb_page(guard_va);
        }
    }
    pt_spin_unlock(lock_flags);
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn ensure_guard_pt_locked(pml4: *mut u64, va: u64) -> Option<*mut u64> {
    let step = |tbl: *mut u64, idx: usize| -> Option<*mut u64> {
        let cur = core::ptr::read_volatile(tbl.add(idx));
        if (cur & PTE_PRESENT) != 0 {
            if (cur & PTE_HUGE) != 0 {
                return None;
            }
            return Some((cur & PHYS_ADDR_MASK) as *mut u64);
        }
        let f = hr_buddy_alloc(0, 0) as u64;
        if f == 0 {
            return None;
        }
        core::ptr::write_volatile(
            tbl.add(idx),
            (f & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
        );
        Some(f as *mut u64)
    };
    let pdp = step(pml4, ((va >> 39) & 0x1FF) as usize)?;
    let pd = step(pdp, ((va >> 30) & 0x1FF) as usize)?;
    step(pd, ((va >> 21) & 0x1FF) as usize)
}

#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
pub(crate) unsafe fn sync_aarch64_icache_range(start: u64, len: usize) {
    const CACHE_LINE: u64 = 32;
    let mut addr = start & !(CACHE_LINE - 1);
    let end = start.saturating_add(len as u64);
    while addr < end {
        core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack));
        addr += CACHE_LINE;
    }
    core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
}

pub(crate) unsafe fn stage_ring3_blob(
    code_src: *const u8,
    code_len: usize,
    data_src: *const u8,
    data_len: usize,
) -> Result<StagedRing3Blob, i64> {
    let code_pages = code_len.div_ceil(PAGE_SIZE as usize);
    let data_pages = data_len.div_ceil(PAGE_SIZE as usize);
    if code_pages == 0 || code_pages > MAX_RING3_BLOB_PAGES || data_pages > MAX_RING3_BLOB_PAGES {
        return Err(-EINVAL);
    }

    let pml4_frame = hr_buddy_alloc(0, 0);
    if pml4_frame <= 0 {
        return Err(-ENOMEM);
    }
    let user_pml4 = hr_pml4_create(pml4_frame, 0);
    if user_pml4 == 0 {
        hr_buddy_free(0, pml4_frame, 0);
        return Err(-ENOMEM);
    }

    let mut staged = StagedRing3Blob {
        pml4_frame,
        user_pml4,
        data_frames: [0; MAX_RING3_BLOB_PAGES],
        data_pages,
        user_rsp: RING3_BLOB_STACK_BASE + (RING3_BLOB_STACK_SIZE as u64) - 16,
    };

    // 1. Allocate zeroed buddy frames for code, copy machine code via supervisor direct map,
    //    then map strictly `PTE_USER_RX` (`!PTE_WRITABLE`, `!PTE_NX`, stripping direct-map W!).
    let user_rx = PTE_USER as i64;
    let user_rw_nx = (PTE_USER | PTE_WRITABLE | PTE_NX) as i64;

    for i in 0..code_pages {
        let frame = hr_buddy_alloc(0, 0);
        if frame <= 0 {
            staged.destroy();
            return Err(-ENOMEM);
        }
        let off = i * (PAGE_SIZE as usize);
        let copy_n = (code_len - off).min(PAGE_SIZE as usize);
        core::ptr::copy_nonoverlapping(code_src.add(off), frame as *mut u8, copy_n);
        #[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
        sync_aarch64_icache_range(frame as u64, PAGE_SIZE as usize);
        let va = RING3_BLOB_CODE_BASE + (i as u64) * PAGE_SIZE;
        if hr_page_map(user_pml4, va as i64, frame, user_rx, 0) != 0 {
            hr_buddy_free(0, frame, 0);
            staged.destroy();
            return Err(-ENOMEM);
        }
    }
    // Unmapped 4 KiB guard page immediately following code segment.
    map_explicit_guard_slot(
        user_pml4,
        RING3_BLOB_CODE_BASE + (code_pages as u64) * PAGE_SIZE,
    );

    // 2. Optional user data region (`PTE_USER_RW | PTE_NX`) surrounded by 4 KiB guard pages.
    if data_pages > 0 {
        map_explicit_guard_slot(user_pml4, RING3_BLOB_DATA_BASE - PAGE_SIZE);
        for i in 0..data_pages {
            let frame = hr_buddy_alloc(0, 0);
            if frame <= 0 {
                staged.destroy();
                return Err(-ENOMEM);
            }
            let off = i * (PAGE_SIZE as usize);
            let copy_n = (data_len - off).min(PAGE_SIZE as usize);
            core::ptr::copy_nonoverlapping(data_src.add(off), frame as *mut u8, copy_n);
            let va = RING3_BLOB_DATA_BASE + (i as u64) * PAGE_SIZE;
            if hr_page_map(user_pml4, va as i64, frame, user_rw_nx, 0) != 0 {
                hr_buddy_free(0, frame, 0);
                staged.destroy();
                return Err(-ENOMEM);
            }
            staged.data_frames[i] = frame as u64;
        }
        map_explicit_guard_slot(
            user_pml4,
            RING3_BLOB_DATA_BASE + (data_pages as u64) * PAGE_SIZE,
        );
    }

    // 3. 16 KiB user stack (`PTE_USER_RW | PTE_NX`) with lower and upper 4 KiB guard pages.
    map_explicit_guard_slot(user_pml4, RING3_BLOB_STACK_BASE - PAGE_SIZE);
    for i in 0..STACK_PAGES {
        let frame = hr_buddy_alloc(0, 0);
        if frame <= 0 {
            staged.destroy();
            return Err(-ENOMEM);
        }
        let va = RING3_BLOB_STACK_BASE + (i as u64) * PAGE_SIZE;
        if hr_page_map(user_pml4, va as i64, frame, user_rw_nx, 0) != 0 {
            hr_buddy_free(0, frame, 0);
            staged.destroy();
            return Err(-ENOMEM);
        }
    }
    map_explicit_guard_slot(
        user_pml4,
        RING3_BLOB_STACK_BASE + (STACK_PAGES as u64) * PAGE_SIZE,
    );

    Ok(staged)
}

#[cfg(test)]
pub(crate) unsafe fn stage_and_teardown_ring3_blob_for_test(
    code: &[u8],
    data: &mut [u8],
) -> Result<(u64, u64), i64> {
    let staged = stage_ring3_blob(code.as_ptr(), code.len(), data.as_ptr(), data.len())?;
    let code_pte = super::hr_page_get_pte(staged.user_pml4, RING3_BLOB_CODE_BASE);
    let guard_pte = super::hr_page_get_pte(staged.user_pml4, RING3_BLOB_STACK_BASE - PAGE_SIZE);
    assert_eq!(staged.user_rsp & 0xF, 0, "user_rsp must be 16-byte aligned");
    // Verify ZERO supervisor PDPT[0..4] (0..4 GiB kernel/table/buddy/MMIO) and ZERO PML4[1..512]
    // entries have PTE_USER set, while 0x40_0000_0000 (code/data/stack) sits cleanly in PDPT[256]!
    let pml4e0 = core::ptr::read_volatile(staged.user_pml4 as *const u64);
    let user_pdpt = (pml4e0 & PHYS_ADDR_MASK) as *const u64;
    for pdp_i in 0..4usize {
        assert_eq!(
            core::ptr::read_volatile(user_pdpt.add(pdp_i)) & PTE_USER,
            0,
            "user_pdpt[{pdp_i}] (supervisor 0..4 GiB) must never have PTE_USER"
        );
    }
    for pml4_i in 1..512usize {
        assert_eq!(
            core::ptr::read_volatile((staged.user_pml4 as *const u64).add(pml4_i)) & PTE_USER,
            0
        );
    }
    for sup_va in [
        0x0010_0000u64,
        0x00A0_5000,
        0x01A0_0000,
        BUDDY_PHYS_BASE,
        0xFEE0_0000,
    ] {
        assert!(
            !super::hr_check_user_range(staged.user_pml4, sup_va, 4096, false, true),
            "supervisor VA {sup_va:#x} must not be user-accessible"
        );
    }
    assert!(super::hr_check_user_range(
        staged.user_pml4,
        RING3_BLOB_CODE_BASE,
        4096,
        false,
        true
    ));
    assert!(!super::hr_check_user_range(
        staged.user_pml4,
        RING3_BLOB_CODE_BASE,
        4096,
        true,
        true
    ));
    assert!(super::hr_check_user_range(
        staged.user_pml4,
        RING3_BLOB_DATA_BASE,
        4096,
        true,
        true
    ));
    assert!(super::hr_check_user_range(
        staged.user_pml4,
        RING3_BLOB_STACK_BASE,
        RING3_BLOB_STACK_SIZE,
        true,
        true
    ));
    assert_eq!(super::hr_count_rwx_pages(staged.user_pml4), 0);
    // Verify code frame identity alias in KERNEL_PML4 had PTE_WRITABLE stripped!
    let k_pml4 = super::clean_kernel_pml4() as i64;
    let code_phys = code_pte & PHYS_ADDR_MASK;
    if super::alias_wx::is_low4g_buddy_phys(code_phys) {
        assert_eq!(
            super::hr_page_get_pte(k_pml4, code_phys) & PTE_WRITABLE,
            0,
            "KERNEL_PML4 direct-map alias of Ring-3 RX code must be read-only"
        );
    }
    // Simulate user data write + copy-out.
    if !data.is_empty() {
        core::ptr::write_volatile(staged.data_frames[0] as *mut u8, 0x7E);
        staged.copy_data_out(data.as_mut_ptr(), data.len());
    }
    staged.destroy();
    Ok((code_pte, guard_pte))
}

/// Executes machine code `[code_ptr, code_ptr + code_len)` in genuine hardware `CPL=3` (`x86_64`
/// `swapgs + iretq`) or `EL0t` (`aarch64` `eret`) inside a freshly cloned isolated `user_pml4`
/// at `0x0000_0040_0000_0000` (`PML4[8]`), routing all `syscall`/`int 0x80`/`svc #0` traps through
/// HR-OS `syscall_dispatch` (`abi_mode = 1`).
///
/// - Clean `SYS_EXIT(code)`: copies `user_data` out (when `user_data_len > 0`), tears down
///   `user_pml4` and all user frames, restores supervisor state, and returns `code & 0xFFFF_FFFF`.
/// - Any Ring-3 / EL0 hardware fault (`#DE=0, #DB=1, #UD=6, #GP=13, #PF=14, #XM=19`, non-canonical
///   `sysretq` -> `-1013`, AArch64 `EC` -> `-(1000 + ec)`): tears down `user_pml4` and returns
///   `-(1000 + vec)`.
///
/// # Safety
/// Must be invoked in Ring-0 / EL1 supervisor mode with valid initialized GDT/TSS/IDT (or `VBAR_EL1`)
/// and valid supervisor buffers `[code_ptr, code_ptr + code_len)` and `[user_data_ptr, +len)`.
#[no_mangle]
pub unsafe extern "C" fn hr_ring3_run_blob(
    _pid: i64,
    code_ptr: i64,
    code_len: i64,
    user_data_ptr: i64,
    user_data_len: i64,
    _arg_rdi: i64,
) -> i64 {
    if code_ptr == 0
        || code_len <= 0
        || (code_len as usize) > MAX_RING3_BLOB_BYTES
        || user_data_len < 0
        || (user_data_len as usize) > MAX_RING3_BLOB_BYTES
        || (user_data_len > 0 && user_data_ptr == 0)
    {
        return -EINVAL;
    }

    #[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        -libhr_common::syscall::ENOSYS
    }

    #[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let code_src = crate::hw_io::translate_addr(code_ptr) as *const u8;
        let data_src = if user_data_len > 0 {
            crate::hw_io::translate_addr(user_data_ptr) as *const u8
        } else {
            core::ptr::null()
        };
        let kernel_cr3 = super::clean_kernel_pml4();
        if kernel_cr3 == 0 {
            return -EINVAL;
        }
        let staged = match stage_ring3_blob(
            code_src,
            code_len as usize,
            data_src,
            user_data_len as usize,
        ) {
            Ok(s) => s,
            Err(err) => return err,
        };

        #[cfg(target_arch = "x86_64")]
        let saved_flags = crate::interrupts::hr_save_cli();
        #[cfg(target_arch = "aarch64")]
        let saved_flags = crate::hw_io::hr_save_cli();

        let local = crate::cpu_local::current_cpu_local_ptr();
        let cpu = crate::cpu_local::current_cpu_id();
        let prev_pid = crate::cpu_local::hr_get_current_pid();
        let prev_abi = core::ptr::read_volatile(&raw const (*local).abi_mode);
        let prev_depth = core::ptr::read_volatile(&raw const (*local).ring3_depth);
        let prev_upml4 = core::ptr::read_volatile(&raw const (*local).active_user_pml4);
        let prev_ufs = core::ptr::read_volatile(&raw const (*local).user_fs_base);
        let prev_kpti_cr3 = core::ptr::read_volatile(&raw const (*local).user_kpti_cr3);
        let prev_kernel_cr3 = core::ptr::read_volatile(&raw const (*local).kernel_cr3);

        #[cfg(target_arch = "x86_64")]
        let (prev_rsp0, prev_kfs) = {
            let r0 = crate::gdt::get_tss_rsp0();
            let kfs = crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_FS_BASE);
            let ktop = crate::gdt::ring3_blob_kernel_stack_top() & !0xF;
            crate::gdt::set_tss_rsp0(ktop);
            if kfs != 0 {
                super::KERNEL_FS_BASE_SAVED.store(kfs, core::sync::atomic::Ordering::Release);
            }
            core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, kfs);
            (r0, kfs)
        };
        #[cfg(target_arch = "aarch64")]
        let prev_rsp0 = {
            let r0 = crate::hw_io::hr_get_tss_rsp0() as u64;
            let ktop = ((&raw const AARCH64_BLOB_KSTACK.data) as *const u8 as u64 + 32768) & !0xF;
            crate::hw_io::hr_set_tss_rsp0(ktop as i64);
            r0
        };

        crate::cpu_local::hr_set_current_pid(_pid);
        core::ptr::write_volatile(&raw mut (*local).abi_mode, ABI_HROS_MICROKERNEL as u64);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, 1);
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, staged.user_pml4 as u64);
        core::ptr::write_volatile(&raw mut (*local).saved_kernel_pml4, kernel_cr3);
        core::ptr::write_volatile(&raw mut (*local).user_fs_base, 0);
        core::ptr::write_volatile(&raw mut (*local).blob_exit_code, 0);
        core::ptr::write_volatile(&raw mut (*local).blob_faulted, 0);

        super::hr_switch_cr3(staged.user_pml4);

        let jmp_ptr = (&raw mut BLOB_JMP_BUFS[cpu]).cast::<BlobSupervisorJmpBuf>();
        if blob_supervisor_setjmp(jmp_ptr) == 0 {
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 1);
            #[cfg(target_arch = "x86_64")]
            super::enter_ring3_with_rdi(RING3_BLOB_CODE_BASE, staged.user_rsp, _arg_rdi as u64);
            #[cfg(target_arch = "aarch64")]
            super::hr_enter_ring3_with_arg(RING3_BLOB_CODE_BASE, staged.user_rsp, _arg_rdi as u64);
        }

        // Returned from clean `SYS_EXIT(code)` or hardware fault (`-(1000 + vec)`).
        core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 0);
        BLOB_JMP_BUFS[cpu].words.fill(0);
        let exit_code = core::ptr::read_volatile(&raw const (*local).blob_exit_code);
        let faulted = core::ptr::read_volatile(&raw const (*local).blob_faulted) != 0;

        // Restore clean supervisor CR3 / TTBR0_EL1, TSS.rsp0, GS/FS, PID, and ABI mode (0).
        super::hr_switch_cr3(kernel_cr3 as i64);

        #[cfg(target_arch = "x86_64")]
        {
            let self_addr = local as usize as u64;
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_GS_BASE, self_addr);
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_KERNEL_GS_BASE, 0);
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, prev_kfs);
            core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, prev_kfs);
            crate::gdt::set_tss_rsp0(prev_rsp0);
        }
        #[cfg(target_arch = "aarch64")]
        {
            core::arch::asm!(
                "msr tpidr_el0, xzr",
                options(nomem, nostack, preserves_flags)
            );
            crate::hw_io::hr_set_tss_rsp0(prev_rsp0 as i64);
        }

        core::ptr::write_volatile(&raw mut (*local).user_fs_base, prev_ufs);
        core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, prev_kpti_cr3);
        core::ptr::write_volatile(&raw mut (*local).kernel_cr3, prev_kernel_cr3);
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, prev_upml4);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, prev_depth);
        core::ptr::write_volatile(&raw mut (*local).abi_mode, prev_abi);
        crate::cpu_local::hr_set_current_pid(prev_pid);

        if !faulted && user_data_len > 0 {
            let data_dst = crate::hw_io::translate_addr(user_data_ptr) as *mut u8;
            staged.copy_data_out(data_dst, user_data_len as usize);
        }
        if _pid > 0 {
            crate::virtio_gpu::cleanup_pid(_pid as u64);
            crate::virtio_blk_pci::release_el0_owner_pid(_pid as u64);
            super::mmio_dma::cleanup_user_dma_pid(_pid as u64);
        }
        staged.destroy();

        #[cfg(target_arch = "x86_64")]
        crate::interrupts::hr_restore_flags(saved_flags);
        #[cfg(target_arch = "aarch64")]
        crate::hw_io::hr_restore_flags(saved_flags);

        exit_code
    }
}

#[cfg(test)]
mod strnlen_tests {
    use core::sync::atomic::Ordering;

    use super::*;

    struct TestLockGuard;

    impl TestLockGuard {
        fn acquire() -> Self {
            while super::super::PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || super::super::PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }

    impl Drop for TestLockGuard {
        fn drop(&mut self) {
            super::super::PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    #[test]
    fn test_hr_strnlen_user_cross_page_guard_and_fault_rejection() {
        let _guard = TestLockGuard::acquire();
        unsafe {
            super::super::reset_buddy_for_test_with_cap(None);
            let k_pml4 = hr_buddy_alloc(0, 0);
            let pdpt = hr_buddy_alloc(0, 0);
            assert!(k_pml4 != 0 && pdpt != 0);
            core::ptr::write_volatile(k_pml4 as *mut u64, ((pdpt as u64) & PHYS_ADDR_MASK) | 0x3);
            super::super::hr_switch_cr3(k_pml4);
            super::super::hr_paging_init(k_pml4);

            let pool = hr_buddy_alloc(0, 0);
            let u_pml4 = hr_pml4_create(pool, 0);
            let p0 = hr_buddy_alloc(0, 0);
            let p1 = hr_buddy_alloc(0, 0);
            let u_base: i64 = 0x0000_0040_0090_0000;
            let rw_u = (PTE_USER | PTE_WRITABLE | PTE_NX) as i64;
            assert_eq!(hr_page_map(u_pml4, u_base, p0, rw_u, 0), 0);
            assert_eq!(hr_page_map(u_pml4, u_base + 4096, p1, rw_u, 0), 0);

            let local = crate::cpu_local::current_cpu_local_ptr();
            core::ptr::write_volatile(&raw mut (*local).active_user_pml4, u_pml4 as u64);

            // 1. Single-page NUL-terminated string & max_len truncation.
            let hello = b"hello-hros\0";
            assert_eq!(
                hr_copy_to_user(u_base, hello.as_ptr() as i64, hello.len() as i64),
                0
            );
            assert_eq!(hr_strnlen_user(u_base, 64), 10);
            assert_eq!(hr_strnlen_user(u_base, 5), 5);
            assert_eq!(hr_strnlen_user(u_base, 0), 0);

            // 2. Cross-page string starting 4 bytes before page 0 -> page 1 boundary.
            let cross = b"abcdef\0";
            assert_eq!(
                hr_copy_to_user(u_base + 4092, cross.as_ptr() as i64, cross.len() as i64),
                0
            );
            assert_eq!(hr_strnlen_user(u_base + 4092, 32), 6);

            // 3. String terminating right before unmapped page 2 succeeds without faulting!
            let edge = b"ok\0";
            assert_eq!(
                hr_copy_to_user(u_base + 8189, edge.as_ptr() as i64, edge.len() as i64),
                0
            );
            assert_eq!(hr_strnlen_user(u_base + 8189, 256), 2);

            // 4. Unterminated string running into unmapped page 2 faults with -EFAULT (-14).
            let no_nul = b"XXXX";
            assert_eq!(
                hr_copy_to_user(u_base + 8188, no_nul.as_ptr() as i64, no_nul.len() as i64),
                0
            );
            assert_eq!(hr_strnlen_user(u_base + 8188, 16), -EFAULT);

            // 5. Reject NULL, supervisor kernel window, buddy pool, and negative max_len.
            assert_eq!(hr_strnlen_user(0, 16), -EFAULT);
            assert_eq!(
                hr_strnlen_user(libhr_common::kernel_layout::MEM_PROC_TABLE as i64, 16),
                -EFAULT
            );
            assert_eq!(hr_strnlen_user(BUDDY_PHYS_BASE as i64, 16), -EFAULT);
            assert_eq!(hr_strnlen_user(u_base, -1), -EFAULT);

            core::ptr::write_volatile(&raw mut (*local).active_user_pml4, 0);
            hr_pml4_destroy(u_pml4, 0);
            hr_buddy_free(0, pool, 0);
            super::super::hr_switch_cr3(0);
        }
    }
}
