//! Isolated Ring-3 ELF64 execution, 32 KiB guarded per-child kernel stacks, 16-byte-aligned
//! SysV initial user stacks, and bounded `CHILD_PROC_TABLE` lifecycle management.

use alloc::vec::Vec;

#[cfg(all(not(test), target_arch = "aarch64", not(feature = "servo_user")))]
use super::PTE_USER_RX;
#[cfg(all(
    not(test),
    not(feature = "servo_user"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use super::{
    build_ring3_page_mappings, compute_ring3_entry_va, compute_variant2_tls_layout,
    generate_ring3_stack_canary, init_sysv_empty_user_stack, populate_variant2_tls_image,
    HIGH_INITIAL_USER_RSP, HIGH_USER_GUARD_VADDR, HIGH_USER_STACK_BOTTOM, PTE_USER_RW,
    USER_STACK_PAGES, USER_TLS_REGION_BASE,
};
#[cfg(test)]
use super::{init_sysv_empty_user_stack, USER_STACK_PAGES};
use super::{
    is_entry_in_executable_segment, load_and_stage_elf64_image, Elf64LoadInfo, Elf64LoadedImage,
    Elf64RelroInfo, Elf64SegmentDesc, Elf64TlsInfo, ELF_MAGIC, EMPTY_ELF_SEGMENT, ET_EXEC,
    MAX_CHILD_PROCS, MAX_ELF_SEGMENTS, MAX_SPAWN_BINARY_BYTES, PAGE_SIZE, PROT_EXEC, PROT_READ,
    PROT_WRITE,
};
#[cfg(all(not(test), target_arch = "x86_64", not(feature = "servo_user")))]
use super::{
    Ring3PageMapping, INITIAL_USER_RSP, MEM_BUDDY_METADATA, MEM_USER_PML4_POOL,
    RING3_KERNEL_STACK_GUARD_BYTES, RING3_KERNEL_STACK_TOTAL_BYTES, USER_GUARD_VADDR,
    USER_STACK_BYTES, USER_STACK_TOP,
};
use crate::errno_impl::*;

#[derive(Copy, Clone, Debug)]
pub struct ChildProcEntry {
    pub pid: i32,
    pub active: bool,
    pub exited: bool,
    pub exit_status: i32,
    pub e_type: u16,
    pub entry_point: u64,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub tls: Option<Elf64TlsInfo>,
    pub relro: Option<Elf64RelroInfo>,
    pub raw_alloc: *mut u8,
    pub image_base: *mut u8,
    pub image_size: usize,
    pub mapped_entry: usize,
    pub thread_handle: u64,
    pub segments: [Elf64SegmentDesc; MAX_ELF_SEGMENTS],
    pub segment_count: usize,
}

pub const EMPTY_CHILD_PROC: ChildProcEntry = ChildProcEntry {
    pid: 0,
    active: false,
    exited: false,
    exit_status: 0,
    e_type: ET_EXEC,
    entry_point: 0,
    min_vaddr: 0,
    max_vaddr: 0,
    tls: None,
    relro: None,
    raw_alloc: core::ptr::null_mut(),
    image_base: core::ptr::null_mut(),
    image_size: 0,
    mapped_entry: 0,
    thread_handle: 0,
    segments: [EMPTY_ELF_SEGMENT; MAX_ELF_SEGMENTS],
    segment_count: 0,
};

pub(crate) static mut CHILD_PROC_TABLE: [ChildProcEntry; MAX_CHILD_PROCS] =
    [EMPTY_CHILD_PROC; MAX_CHILD_PROCS];
static CHILD_PROC_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut NEXT_FALLBACK_CHILD_PID: i32 = 1000;
/// Atomic bitmask allocator for Ring-3 `MEM_USER_PML4_POOL` slots `1..MAX_USER_PML4` (bit 0 reserved).
static USER_PML4_SLOT_BITMAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

pub(crate) struct ChildProcLockGuard;

impl ChildProcLockGuard {
    #[inline]
    pub(crate) fn acquire() -> Self {
        use core::sync::atomic::Ordering;
        while CHILD_PROC_LOCK.load(Ordering::Relaxed)
            || CHILD_PROC_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for ChildProcLockGuard {
    #[inline]
    fn drop(&mut self) {
        CHILD_PROC_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Atomically claims an unused Ring-3 `MEM_USER_PML4_POOL` slot in `1..MAX_USER_PML4`.
pub fn alloc_user_pml4_slot() -> Option<i64> {
    use core::sync::atomic::Ordering;
    let max_slots = libhr_common::kernel_layout::MAX_USER_PML4.min(64);
    let mut cur = USER_PML4_SLOT_BITMAP.load(Ordering::Acquire);
    loop {
        let free_idx = (!cur).trailing_zeros() as usize;
        if free_idx == 0 || free_idx >= max_slots {
            return None;
        }
        let bit = 1u64 << free_idx;
        match USER_PML4_SLOT_BITMAP.compare_exchange_weak(
            cur,
            cur | bit,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_prev) => return Some(free_idx as i64),
            Err(observed) => cur = observed,
        }
    }
}

/// Releases a previously allocated Ring-3 `MEM_USER_PML4_POOL` slot back to the bitmap.
pub fn free_user_pml4_slot(slot: i64) {
    let max_slots = libhr_common::kernel_layout::MAX_USER_PML4.min(64);
    if slot > 0 && (slot as usize) < max_slots {
        USER_PML4_SLOT_BITMAP.fetch_and(
            !(1u64 << (slot as u32)),
            core::sync::atomic::Ordering::Release,
        );
    }
}

#[cfg(all(
    not(test),
    not(feature = "servo_user"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct UserPml4SlotGuard(i64);

#[cfg(all(
    not(test),
    not(feature = "servo_user"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl Drop for UserPml4SlotGuard {
    fn drop(&mut self) {
        free_user_pml4_slot(self.0);
    }
}

/// Dedicated 32 KiB Ring-0 kernel stack with a bottom 4 KiB `PROT_NONE` guard page allocated per
/// Ring-3 child task and bound to `TSS.rsp0` + `MEM_TRAPFRAME_TABLE[pid].kernel_rsp0`.
#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
struct Ring3KernelStackGuard {
    base: *mut u8,
    kernel_pml4: i64,
    prev_tss_rsp0: i64,
    tf_rsp0_addr: usize,
    prev_tf_rsp0: u64,
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
impl Ring3KernelStackGuard {
    unsafe fn allocate_and_activate(kernel_pml4: i64, pid: i32) -> Option<Self> {
        extern "C" {
            fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
            fn hr_get_tss_rsp0() -> i64;
            fn hr_set_tss_rsp0(rsp: i64);
        }
        let base = crate::memory::mmap_alloc_pages(RING3_KERNEL_STACK_TOTAL_BYTES, PAGE_SIZE);
        if base.is_null() {
            return None;
        }
        core::ptr::write_bytes(base, 0, RING3_KERNEL_STACK_TOTAL_BYTES);
        if kernel_pml4 != 0
            && hr_protect_pages(kernel_pml4, base as u64, RING3_KERNEL_STACK_GUARD_BYTES, 0) != 0
        {
            if crate::memory::munmap(base, RING3_KERNEL_STACK_TOTAL_BYTES) != 0 {
                crate::serial_log(b"[ELF] WARN: munmap child kstack rollback failed\r\n");
            }
            return None;
        }
        let kstack_top = ((base as usize) + RING3_KERNEL_STACK_TOTAL_BYTES) & !0xFusize;
        let prev_tss_rsp0 = hr_get_tss_rsp0();
        hr_set_tss_rsp0(kstack_top as i64);

        let (tf_rsp0_addr, prev_tf_rsp0) =
            if pid > 0 && (pid as usize) <= libhr_common::kernel_layout::PROC_MAX_COUNT {
                let slot_idx = (pid as usize) & (libhr_common::kernel_layout::PROC_MAX_COUNT - 1);
                let addr = libhr_common::kernel_layout::MEM_TRAPFRAME_TABLE
                    + slot_idx * libhr_common::kernel_layout::TRAPFRAME_SIZE
                    + libhr_common::kernel_layout::TF_OFF_KERNEL_RSP0;
                let prev = core::ptr::read_volatile(addr as *const u64);
                core::ptr::write_volatile(addr as *mut u64, kstack_top as u64);
                (addr, prev)
            } else {
                (0, 0)
            };

        Some(Self {
            base,
            kernel_pml4,
            prev_tss_rsp0,
            tf_rsp0_addr,
            prev_tf_rsp0,
        })
    }
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
impl Drop for Ring3KernelStackGuard {
    fn drop(&mut self) {
        extern "C" {
            fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
            fn hr_set_tss_rsp0(rsp: i64);
        }
        unsafe {
            if self.prev_tss_rsp0 != 0 {
                hr_set_tss_rsp0(self.prev_tss_rsp0);
            }
            if self.tf_rsp0_addr != 0 {
                core::ptr::write_volatile(self.tf_rsp0_addr as *mut u64, self.prev_tf_rsp0);
            }
            let data_ptr = self.base.add(RING3_KERNEL_STACK_GUARD_BYTES);
            let data_len = RING3_KERNEL_STACK_TOTAL_BYTES - RING3_KERNEL_STACK_GUARD_BYTES;
            for i in 0..data_len {
                core::ptr::write_volatile(data_ptr.add(i), 0);
            }
            if self.kernel_pml4 != 0 {
                let rc = hr_protect_pages(
                    self.kernel_pml4,
                    self.base as u64,
                    RING3_KERNEL_STACK_GUARD_BYTES,
                    (PROT_READ | PROT_WRITE) as i32,
                );
                if rc != 0 {
                    crate::serial_log(b"[ELF] WARN: failed to restore child kstack guard prot\r\n");
                    return;
                }
            }
            if crate::memory::munmap(self.base, RING3_KERNEL_STACK_TOTAL_BYTES) != 0 {
                crate::serial_log(b"[ELF] WARN: munmap child kstack failed\r\n");
            }
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
const MAP_SHARED_ANON: usize = 0x21;
#[cfg(all(test, target_arch = "x86_64"))]
const MAP_PRIVATE_ANON: usize = 0x22;
#[cfg(all(test, target_arch = "x86_64"))]
const HOST_USER_STACK_TOTAL_LEN: usize = (USER_STACK_PAGES + 1) * PAGE_SIZE;

#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(super) unsafe fn host_mmap(len: usize, prot: usize, flags: usize) -> *mut u8 {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") 9isize => ret,
        in("rdi") 0usize,
        in("rsi") len,
        in("rdx") prot,
        in("r10") flags,
        in("r8") -1isize,
        in("r9") 0usize,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    if (-4095..0).contains(&ret) {
        core::ptr::null_mut()
    } else {
        ret as usize as *mut u8
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(super) unsafe fn host_mmap_shared(len: usize, prot: usize) -> *mut u8 {
    host_mmap(len, prot, MAP_SHARED_ANON)
}

#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(super) unsafe fn host_munmap(addr: usize, len: usize) -> isize {
    let ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") 11isize => ret,
        in("rdi") addr,
        in("rsi") len,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    ret
}

#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(super) unsafe fn host_mprotect(addr: usize, len: usize, prot: usize) -> isize {
    let mut mprot_ret: isize;
    core::arch::asm!(
        "syscall",
        inlateout("rax") 10isize => mprot_ret,
        in("rdi") addr,
        in("rsi") len,
        in("rdx") prot,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    mprot_ret
}

#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
unsafe fn host_wait4(pid: isize, wstatus: *mut i32) -> isize {
    loop {
        let ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") 61isize => ret,
            in("rdi") pid,
            in("rsi") wstatus,
            in("rdx") 0usize,
            in("r10") 0usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        if ret != -4 {
            return ret;
        }
    }
}

#[cfg(all(
    not(test),
    not(feature = "servo_user"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
unsafe fn map_ring3_tls_if_present(
    user_pml4: i64,
    loaded: &Elf64LoadedImage,
    buddy_meta: i64,
) -> Result<Option<u64>, i32> {
    extern "C" {
        fn hr_buddy_alloc(meta_base: i64, order: i64) -> i64;
        fn hr_page_map(pml4: i64, virt: i64, phys: i64, flags: i64, buddy_meta: i64) -> i64;
    }
    let Some(tls) = loaded.info.tls else {
        return Ok(None);
    };
    let min_vaddr_page = loaded.info.min_vaddr & !((PAGE_SIZE as u64) - 1);
    let tdata_slice: &[u8] = if tls.filesz > 0 && tls.vaddr >= min_vaddr_page {
        let rel = (tls.vaddr - min_vaddr_page) as usize;
        if rel
            .checked_add(tls.filesz)
            .is_some_and(|end| end <= loaded.image_size)
        {
            core::slice::from_raw_parts(loaded.image_base.add(rel), tls.filesz)
        } else {
            return Err(ENOEXEC);
        }
    } else {
        &[]
    };
    let layout = compute_variant2_tls_layout(&tls, USER_TLS_REGION_BASE)?;
    let canary = generate_ring3_stack_canary();
    let tls_image = populate_variant2_tls_image(&layout, tdata_slice, canary)?;
    for i in 0..layout.total_pages {
        let phys_frame = hr_buddy_alloc(buddy_meta, 0);
        if phys_frame <= 0 {
            return Err(ENOMEM);
        }
        core::ptr::copy_nonoverlapping(
            tls_image.as_ptr().add(i * PAGE_SIZE),
            phys_frame as *mut u8,
            PAGE_SIZE,
        );
        let va = layout.region_va + (i as u64) * (PAGE_SIZE as u64);
        if hr_page_map(user_pml4, va as i64, phys_frame, PTE_USER_RW, buddy_meta) < 0 {
            return Err(ENOMEM);
        }
    }
    Ok(Some(layout.tp_va))
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
fn select_x86_64_user_stack(page_mappings: &[Ring3PageMapping]) -> (u64, i64, u64) {
    let low_guard = USER_GUARD_VADDR as u64;
    let overlaps_low = page_mappings
        .iter()
        .any(|m| m.target_va >= low_guard && m.target_va < USER_STACK_TOP);
    if overlaps_low {
        (
            HIGH_USER_STACK_BOTTOM,
            HIGH_USER_GUARD_VADDR,
            HIGH_INITIAL_USER_RSP,
        )
    } else {
        (
            USER_STACK_TOP - (USER_STACK_BYTES as u64),
            USER_GUARD_VADDR,
            INITIAL_USER_RSP,
        )
    }
}

/// Executes a staged ELF64 image inside an isolated Ring-3 `user_pml4` with exact `ET_EXEC`
/// `p_vaddr` placement, strict per-segment W^X + `PT_GNU_RELRO` (`R--`), Variant-II `PT_TLS`
/// (`fs:0` self-pointer + `fs:0x28` CSPRNG canary), a guarded 256 KiB SysV user stack, and a
/// dedicated 32 KiB guarded Ring-0 kernel stack.
///
/// # Safety
/// `loaded` must refer to a live `Elf64LoadedImage` with initialized bare-metal paging and GDT/TSS.
#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
pub unsafe fn execute_elf64_in_ring3_with_pid(loaded: &Elf64LoadedImage, child_pid: i32) -> i32 {
    extern "C" {
        fn hr_get_active_pml4() -> i64;
        fn hr_pml4_create(pool_base: i64, slot: i64) -> i64;
        fn hr_pml4_destroy(pml4: i64, buddy_meta: i64);
        fn hr_page_map(pml4: i64, virt: i64, phys: i64, flags: i64, buddy_meta: i64) -> i64;
        fn hr_guard_page_set(pml4: i64, vaddr: i64);
        fn hr_switch_cr3(pml4_addr: i64);
        fn hr_buddy_alloc(meta_base: i64, order: i64) -> i64;
        fn hr_set_user_fs_base(addr: u64) -> i64;
        fn hr_thread_launch_slot(slot: i64, entry_rip: u64, user_rsp: u64, user_rdi: u64) -> i64;
    }
    let page_mappings = match build_ring3_page_mappings(loaded) {
        Ok(plan) => plan,
        Err(err) => return -err,
    };
    let ring3_entry = match compute_ring3_entry_va(loaded) {
        Ok(va) => va,
        Err(err) => return -err,
    };
    let Some(slot) = alloc_user_pml4_slot() else {
        return -EAGAIN;
    };
    let _slot_guard = UserPml4SlotGuard(slot);
    let kernel_cr3 = hr_get_active_pml4();
    let Some(_kstack_guard) = Ring3KernelStackGuard::allocate_and_activate(kernel_cr3, child_pid)
    else {
        return -ENOMEM;
    };
    let user_pml4 = hr_pml4_create(MEM_USER_PML4_POOL as i64, slot);
    if user_pml4 == 0 {
        return -ENOMEM;
    }
    for m in &page_mappings {
        let phys_frame = hr_buddy_alloc(MEM_BUDDY_METADATA as i64, 0);
        if phys_frame <= 0 {
            hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
            return -ENOMEM;
        }
        core::ptr::write_bytes(phys_frame as *mut u8, 0, PAGE_SIZE);
        let copy_len = PAGE_SIZE.min(loaded.image_size.saturating_sub(m.staging_offset));
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(
                loaded.image_base.add(m.staging_offset),
                phys_frame as *mut u8,
                copy_len,
            );
        }
        if hr_page_map(
            user_pml4,
            m.target_va as i64,
            phys_frame,
            m.pte_flags,
            MEM_BUDDY_METADATA as i64,
        ) < 0
        {
            hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
            return -ENOMEM;
        }
    }
    let (stack_bottom, guard_va, initial_rsp) = select_x86_64_user_stack(&page_mappings);
    for i in 0..USER_STACK_PAGES {
        let stack_va = stack_bottom + (i as u64) * (PAGE_SIZE as u64);
        let phys_frame = hr_buddy_alloc(MEM_BUDDY_METADATA as i64, 0);
        if phys_frame <= 0 {
            hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
            return -ENOMEM;
        }
        core::ptr::write_bytes(phys_frame as *mut u8, 0, PAGE_SIZE);
        if i + 1 == USER_STACK_PAGES {
            let phys_top = (phys_frame as *mut u8).add(PAGE_SIZE);
            let aligned_rsp = init_sysv_empty_user_stack(phys_top);
            debug_assert_eq!(aligned_rsp & 0xF, 0);
        }
        if hr_page_map(
            user_pml4,
            stack_va as i64,
            phys_frame,
            PTE_USER_RW,
            MEM_BUDDY_METADATA as i64,
        ) < 0
        {
            hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
            return -ENOMEM;
        }
    }
    hr_guard_page_set(user_pml4, guard_va);
    let tls_tp_va = match map_ring3_tls_if_present(user_pml4, loaded, MEM_BUDDY_METADATA as i64) {
        Ok(tp) => tp,
        Err(err) => {
            hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
            return -err;
        }
    };
    let eff_pid = if child_pid > 0 {
        child_pid
    } else {
        1000 + slot as i32
    };
    let exit_code = {
        let _ring3_guard =
            super::super::Ring3ContextGuard::enter_with_slot_and_pid(user_pml4, slot, eff_pid);
        if let Some(tp_va) = tls_tp_va {
            let fs_rc = hr_set_user_fs_base(tp_va);
            if fs_rc < 0 {
                crate::serial_log(b"[ELF] WARN: hr_set_user_fs_base failed for PT_TLS\r\n");
            }
        }
        hr_switch_cr3(user_pml4);
        // SysV AMD64 §3.4.1: `_start` enters with 16-byte-aligned `%rsp` pointing to zeroed
        // `[argc=0, argv[0]=NULL, envp[0]=NULL, auxv={AT_NULL,0}]` and `%rdx/%rdi = 0`.
        let rc = hr_thread_launch_slot(slot, ring3_entry, initial_rsp, 0);
        if kernel_cr3 != 0 {
            hr_switch_cr3(kernel_cr3);
        }
        rc
    };
    hr_pml4_destroy(user_pml4, MEM_BUDDY_METADATA as i64);
    exit_code as i32
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "aarch64"))]
unsafe fn sync_aarch64_icache_frame(start: u64, len: usize) {
    const CACHE_LINE: u64 = 32;
    let mut addr = start & !(CACHE_LINE - 1);
    let end = start.saturating_add(len as u64);
    while addr < end {
        core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack));
        addr += CACHE_LINE;
    }
    core::arch::asm!("dsb ish", options(nostack));
    addr = start & !(CACHE_LINE - 1);
    while addr < end {
        core::arch::asm!("ic ivau, {}", in(reg) addr, options(nostack));
        addr += CACHE_LINE;
    }
    core::arch::asm!("dsb ish", "isb", options(nostack));
}

/// Executes a staged AArch64 ELF64 image inside an isolated EL0t `TTBR0_EL1` (`L1..L3`) with
/// exact `ET_EXEC` `p_vaddr` / PIE `L1[256]` placement, strict W^X + `PT_GNU_RELRO` (`R--`),
/// Variant-II `PT_TLS`, and a guarded 256 KiB EL0 user stack via `hr_enter_ring3_with_arg`.
///
/// # Safety
/// `loaded` must refer to a live AArch64 `Elf64LoadedImage` with initialized EL1 paging and `VBAR_EL1`.
#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "aarch64"))]
pub unsafe fn execute_elf64_in_el0_with_pid(loaded: &Elf64LoadedImage, child_pid: i32) -> i32 {
    extern "C" {
        fn hr_buddy_alloc(meta_base: i64, order: i64) -> i64;
        fn hr_buddy_free(meta_base: i64, addr: i64, order: i64);
        fn hr_pml4_create(pool_base: i64, slot: i64) -> i64;
        fn hr_pml4_destroy(pml4: i64, buddy_meta: i64);
        fn hr_page_map(pml4: i64, virt: i64, phys: i64, flags: i64, buddy_meta: i64) -> i64;
        fn hr_guard_page_set(pml4: i64, vaddr: i64);
        fn hr_switch_cr3(pml4_addr: i64);
        fn hr_set_user_fs_base(addr: u64) -> i64;
        fn hr_enter_ring3_with_arg(entry_pc: u64, user_sp: u64, arg: u64) -> !;
    }
    let page_mappings = match build_ring3_page_mappings(loaded) {
        Ok(plan) => plan,
        Err(err) => return -err,
    };
    let ring3_entry = match compute_ring3_entry_va(loaded) {
        Ok(va) => va,
        Err(err) => return -err,
    };
    let Some(slot) = alloc_user_pml4_slot() else {
        return -EAGAIN;
    };
    let _slot_guard = UserPml4SlotGuard(slot);
    let l1_frame = hr_buddy_alloc(0, 0);
    if l1_frame <= 0 {
        return -ENOMEM;
    }
    let user_l1 = hr_pml4_create(l1_frame, 0);
    if user_l1 == 0 {
        hr_buddy_free(0, l1_frame, 0);
        return -ENOMEM;
    }
    for m in &page_mappings {
        let phys_frame = hr_buddy_alloc(0, 0);
        if phys_frame <= 0 {
            hr_pml4_destroy(user_l1, 0);
            hr_buddy_free(0, l1_frame, 0);
            return -ENOMEM;
        }
        core::ptr::write_bytes(phys_frame as *mut u8, 0, PAGE_SIZE);
        let copy_len = PAGE_SIZE.min(loaded.image_size.saturating_sub(m.staging_offset));
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(
                loaded.image_base.add(m.staging_offset),
                phys_frame as *mut u8,
                copy_len,
            );
        }
        if m.pte_flags == PTE_USER_RX {
            sync_aarch64_icache_frame(phys_frame as u64, PAGE_SIZE);
        }
        if hr_page_map(user_l1, m.target_va as i64, phys_frame, m.pte_flags, 0) < 0 {
            hr_buddy_free(0, phys_frame, 0);
            hr_pml4_destroy(user_l1, 0);
            hr_buddy_free(0, l1_frame, 0);
            return -ENOMEM;
        }
    }
    for i in 0..USER_STACK_PAGES {
        let stack_va = HIGH_USER_STACK_BOTTOM + (i as u64) * (PAGE_SIZE as u64);
        let phys_frame = hr_buddy_alloc(0, 0);
        if phys_frame <= 0 {
            hr_pml4_destroy(user_l1, 0);
            hr_buddy_free(0, l1_frame, 0);
            return -ENOMEM;
        }
        core::ptr::write_bytes(phys_frame as *mut u8, 0, PAGE_SIZE);
        if i + 1 == USER_STACK_PAGES {
            let phys_top = (phys_frame as *mut u8).add(PAGE_SIZE);
            let aligned_rsp = init_sysv_empty_user_stack(phys_top);
            debug_assert_eq!(aligned_rsp & 0xF, 0);
        }
        if hr_page_map(user_l1, stack_va as i64, phys_frame, PTE_USER_RW, 0) < 0 {
            hr_buddy_free(0, phys_frame, 0);
            hr_pml4_destroy(user_l1, 0);
            hr_buddy_free(0, l1_frame, 0);
            return -ENOMEM;
        }
    }
    hr_guard_page_set(user_l1, HIGH_USER_GUARD_VADDR);
    let tls_tp_va = match map_ring3_tls_if_present(user_l1, loaded, 0) {
        Ok(tp) => tp,
        Err(err) => {
            hr_pml4_destroy(user_l1, 0);
            hr_buddy_free(0, l1_frame, 0);
            return -err;
        }
    };
    let eff_pid = if child_pid > 0 {
        child_pid
    } else {
        1000 + slot as i32
    };
    let _ring3_guard =
        super::super::Ring3ContextGuard::enter_with_slot_and_pid(user_l1, slot, eff_pid);
    if let Some(tp_va) = tls_tp_va {
        let fs_rc = hr_set_user_fs_base(tp_va);
        if fs_rc < 0 {
            crate::serial_log(b"[ELF] WARN: hr_set_user_fs_base failed on AArch64 PT_TLS\r\n");
        }
    }
    hr_switch_cr3(user_l1);
    hr_enter_ring3_with_arg(ring3_entry, HIGH_INITIAL_USER_RSP, 0);
}

/// Executes a staged ELF64 image inside an isolated Ring-3 `user_pml4`.
///
/// # Safety
/// Same requirements as `execute_elf64_in_ring3_with_pid`.
#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
pub unsafe fn execute_elf64_in_ring3_isolated(loaded: &Elf64LoadedImage) -> i32 {
    execute_elf64_in_ring3_with_pid(loaded, 0)
}

unsafe fn execute_loaded_elf64_entry_with_pid(loaded: &Elf64LoadedImage, _child_pid: i32) -> i32 {
    if loaded.image_base.is_null() || loaded.image_size == 0 {
        return -ENOEXEC;
    }
    let base_addr = loaded.image_base as usize;
    let Some(end_addr) = base_addr.checked_add(loaded.image_size) else {
        return -ENOEXEC;
    };
    if loaded.mapped_entry < base_addr || loaded.mapped_entry >= end_addr {
        return -ENOEXEC;
    }
    let entry_rel = loaded.mapped_entry - base_addr;
    if loaded.segment_count > 0
        && !is_entry_in_executable_segment(
            &loaded.segments[..loaded.segment_count.min(MAX_ELF_SEGMENTS)],
            entry_rel,
            loaded.image_size,
        )
    {
        return -ENOEXEC;
    }
    if *(loaded.mapped_entry as *const u8) == 0 {
        return 0;
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    {
        if loaded.text_prot == 0 {
            let entry_page = loaded.mapped_entry & !(PAGE_SIZE - 1);
            if host_mprotect(entry_page, PAGE_SIZE, (PROT_READ | PROT_EXEC) as usize) != 0 {
                return -1;
            }
        }
        let stack_base = host_mmap(
            HOST_USER_STACK_TOTAL_LEN,
            (PROT_READ | PROT_WRITE) as usize,
            MAP_PRIVATE_ANON,
        );
        if stack_base.is_null() {
            return -1;
        }
        if host_mprotect(stack_base as usize, PAGE_SIZE, 0) != 0 {
            let unmap_rc = host_munmap(stack_base as usize, HOST_USER_STACK_TOTAL_LEN);
            debug_assert_eq!(unmap_rc, 0);
            return -1;
        }
        let user_stack_top = init_sysv_empty_user_stack(stack_base.add(HOST_USER_STACK_TOTAL_LEN));
        debug_assert_eq!(user_stack_top & 0xF, 0);
        let forked_pid: isize;
        core::arch::asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "mov rsp, {user_rsp}",
            "call {entry_rip}",
            "mov edi, eax",
            "mov eax, 60",
            "syscall",
            "ud2",
            "2:",
            inlateout("rax") 56isize => forked_pid,
            in("rdi") 17usize,
            in("rsi") 0usize,
            in("rdx") 0usize,
            in("r10") 0usize,
            in("r8") 0usize,
            user_rsp = in(reg) user_stack_top,
            entry_rip = in(reg) loaded.mapped_entry,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
        if forked_pid < 0 {
            let unmap_rc = host_munmap(stack_base as usize, HOST_USER_STACK_TOTAL_LEN);
            debug_assert_eq!(unmap_rc, 0);
            return -1;
        }
        let mut wstatus: i32 = 0;
        let wait_rc = host_wait4(forked_pid, &mut wstatus);
        let unmap_rc = host_munmap(stack_base as usize, HOST_USER_STACK_TOTAL_LEN);
        debug_assert_eq!(unmap_rc, 0);
        if wait_rc < 0 {
            return -1;
        }
        let term_sig = wstatus & 0x7f;
        if term_sig != 0 {
            -term_sig
        } else {
            (wstatus >> 8) & 0xff
        }
    }
    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
    {
        execute_elf64_in_ring3_with_pid(loaded, _child_pid)
    }
    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "aarch64"))]
    {
        execute_elf64_in_el0_with_pid(loaded, _child_pid)
    }
    #[cfg(any(
        all(not(target_arch = "x86_64"), not(target_arch = "aarch64")),
        all(not(test), feature = "servo_user")
    ))]
    {
        -ENOSYS
    }
}

/// Executes the entry point of a staged `Elf64LoadedImage` and returns its exit/signal status.
///
/// # Safety
/// `loaded` must point to a valid mapped `Elf64LoadedImage` whose `mapped_entry` lies in `PF_X`.
pub unsafe fn execute_loaded_elf64_entry(loaded: &Elf64LoadedImage) -> i32 {
    execute_loaded_elf64_entry_with_pid(loaded, 0)
}

#[cfg_attr(not(test), no_mangle)]
pub extern "C" fn elf_child_thread_entry(arg: *mut u8) -> *mut u8 {
    unsafe {
        let slot = arg as usize;
        if slot >= MAX_CHILD_PROCS || !CHILD_PROC_TABLE[slot].active {
            return core::ptr::null_mut();
        }
        let entry = CHILD_PROC_TABLE[slot];
        let seg_count = entry.segment_count.min(MAX_ELF_SEGMENTS);
        let min_vaddr = if entry.min_vaddr != 0 {
            entry.min_vaddr
        } else {
            entry.entry_point & !((PAGE_SIZE as u64) - 1)
        };
        let max_vaddr = if entry.max_vaddr > min_vaddr {
            entry.max_vaddr
        } else {
            min_vaddr.saturating_add(entry.image_size as u64)
        };
        let loaded = Elf64LoadedImage {
            info: Elf64LoadInfo {
                e_type: entry.e_type,
                entry_point: entry.entry_point,
                phnum: seg_count.max(1) as u16,
                load_segments: seg_count.max(1) as u16,
                min_vaddr,
                max_vaddr,
                tls: entry.tls,
                relro: entry.relro,
            },
            raw_alloc: entry.raw_alloc,
            image_base: entry.image_base,
            image_size: entry.image_size,
            mapped_entry: entry.mapped_entry,
            text_prot: PROT_READ | PROT_EXEC,
            data_prot: PROT_READ | PROT_WRITE,
            segments: entry.segments,
            segment_count: seg_count,
        };
        let code = execute_loaded_elf64_entry_with_pid(&loaded, entry.pid);
        let status_val = if code < 0 {
            (-code) & 0x7f
        } else {
            (code & 0xff) << 8
        };
        core::ptr::write_volatile(&mut CHILD_PROC_TABLE[slot].exit_status, status_val);
        core::ptr::write_volatile(&mut CHILD_PROC_TABLE[slot].exited, true);
        let _state_rc =
            crate::kernel_proc::kernel_proc_set_state(CHILD_PROC_TABLE[slot].pid as u32, 2, 0);
        core::ptr::null_mut()
    }
}

/// Spawns an asynchronous worker pthread to execute `CHILD_PROC_TABLE[slot]`.
///
/// # Safety
/// `slot` must reference an initialized `CHILD_PROC_TABLE` entry when `< MAX_CHILD_PROCS`.
pub unsafe fn spawn_loaded_elf64_async(slot: usize) {
    if slot >= MAX_CHILD_PROCS {
        return;
    }
    let mut tid: crate::pthread::PthreadT = 0;
    let rc = crate::pthread::pthread_create(
        &mut tid,
        core::ptr::null(),
        elf_child_thread_entry,
        slot as *mut u8,
    );
    if rc == 0 && tid != 0 {
        CHILD_PROC_TABLE[slot].thread_handle = tid as u64;
        #[cfg(test)]
        {
            let tcb_slot = tid % crate::pthread::MAX_THREADS;
            crate::pthread::prepare_slot_wait(tcb_slot, (slot + 1) as u64);
            let slot_idx = slot;
            std::thread::spawn(move || unsafe {
                let _ret = elf_child_thread_entry(slot_idx as *mut u8);
                crate::pthread::set_slot_state(tcb_slot, crate::pthread::THREAD_STATE_FINISHED);
            });
        }
    } else {
        let _ret = elf_child_thread_entry(slot as *mut u8);
    }
}

pub(crate) struct ChildSpawnSpec<'a> {
    pub name: &'a [u8],
    pub exit_code: i32,
    pub e_type: u16,
    pub entry_point: u64,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub tls: Option<Elf64TlsInfo>,
    pub relro: Option<Elf64RelroInfo>,
    pub raw_alloc: *mut u8,
    pub image_base: *mut u8,
    pub image_size: usize,
    pub mapped_entry: usize,
    pub segments: [Elf64SegmentDesc; MAX_ELF_SEGMENTS],
    pub segment_count: usize,
}

/// Registers a spawned child process and its `PT_LOAD` segment descriptors in `CHILD_PROC_TABLE`.
/// Returns the positive child PID on success, or `-EAGAIN` when all `MAX_CHILD_PROCS` slots are full.
///
/// # Safety
/// `spec.raw_alloc` and `spec.image_base` must be null or valid allocations from `load_and_map_elf64_segments`.
pub(crate) unsafe fn register_child_spawn_with_segments(spec: ChildSpawnSpec<'_>) -> i32 {
    let ChildSpawnSpec {
        name,
        exit_code,
        e_type,
        entry_point,
        min_vaddr,
        max_vaddr,
        tls,
        relro,
        raw_alloc,
        image_base,
        image_size,
        mapped_entry,
        segments,
        segment_count,
    } = spec;
    let spawn_name = if name.is_empty() { b"child_proc" } else { name };
    let mem_kb = if image_size > 0 {
        (image_size / 1024).max(4)
    } else {
        4096
    };

    // Reserve a free `CHILD_PROC_TABLE` slot BEFORE creating kernel proc entries; NEVER overwrite slot 0!
    {
        let _precheck = ChildProcLockGuard::acquire();
        if !crate::static_ref(&raw const CHILD_PROC_TABLE)
            .iter()
            .any(|e| !e.active)
        {
            return -EAGAIN;
        }
    }

    let spawned = crate::kernel_proc::kernel_proc_spawn(spawn_name, mem_kb, 1) as i32;
    let claim = {
        let _lock = ChildProcLockGuard::acquire();
        let free_slot = crate::static_ref(&raw const CHILD_PROC_TABLE)
            .iter()
            .position(|e| !e.active);
        match free_slot {
            None => Err(EAGAIN),
            Some(slot) => {
                let pid = if spawned > 0 {
                    let _state_rc =
                        crate::kernel_proc::kernel_proc_set_state(spawned as u32, 1, mem_kb);
                    spawned
                } else {
                    let p = NEXT_FALLBACK_CHILD_PID;
                    NEXT_FALLBACK_CHILD_PID = NEXT_FALLBACK_CHILD_PID.saturating_add(1);
                    p
                };
                let has_async_image = mapped_entry != 0 && !image_base.is_null();
                CHILD_PROC_TABLE[slot] = ChildProcEntry {
                    pid,
                    active: true,
                    exited: !has_async_image,
                    exit_status: (exit_code & 0xff) << 8,
                    e_type,
                    entry_point,
                    min_vaddr,
                    max_vaddr,
                    tls,
                    relro,
                    raw_alloc,
                    image_base,
                    image_size,
                    mapped_entry,
                    thread_handle: 0,
                    segments,
                    segment_count,
                };
                Ok((slot, has_async_image, pid))
            }
        }
    };

    let (slot, has_async_image, pid) = match claim {
        Ok(v) => v,
        Err(err) => {
            if spawned > 0
                && !crate::kernel_proc::kernel_proc_kill(spawned as u32)
                && crate::is_serial_verbose()
            {
                crate::serial_log(b"[ELF] WARN: rollback kernel_proc_kill failed");
            }
            return -err;
        }
    };
    if has_async_image {
        spawn_loaded_elf64_async(slot);
    }
    pid
}

/// Registers a spawned child process with optional loaded ELF allocation pointers.
///
/// # Safety
/// `raw_alloc` and `image_base` must be null or valid allocations from `load_and_map_elf64_segments`.
pub unsafe fn register_child_spawn_with_image(
    name: &[u8],
    exit_code: i32,
    entry_point: u64,
    raw_alloc: *mut u8,
    image_base: *mut u8,
    image_size: usize,
    mapped_entry: usize,
) -> i32 {
    register_child_spawn_with_segments(ChildSpawnSpec {
        name,
        exit_code,
        e_type: ET_EXEC,
        entry_point,
        min_vaddr: entry_point & !((PAGE_SIZE as u64) - 1),
        max_vaddr: (entry_point & !((PAGE_SIZE as u64) - 1)).saturating_add(image_size as u64),
        tls: None,
        relro: None,
        raw_alloc,
        image_base,
        image_size,
        mapped_entry,
        segments: [EMPTY_ELF_SEGMENT; MAX_ELF_SEGMENTS],
        segment_count: 0,
    })
}

/// Registers a lightweight child process entry without an ELF memory image.
///
/// # Safety
/// Modifies `CHILD_PROC_TABLE` in bare-metal process state.
pub unsafe fn register_child_spawn(name: &[u8], exit_code: i32, entry_point: u64) -> i32 {
    register_child_spawn_with_image(
        name,
        exit_code,
        entry_point,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        0,
        0,
    )
}

pub struct SpawnBinaryOutcome {
    pub path_bytes: Vec<u8>,
    pub exit_code: i32,
    pub e_type: u16,
    pub entry_point: u64,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub tls: Option<Elf64TlsInfo>,
    pub relro: Option<Elf64RelroInfo>,
    pub raw_alloc: *mut u8,
    pub image_base: *mut u8,
    pub image_size: usize,
    pub mapped_entry: usize,
    pub segments: [Elf64SegmentDesc; MAX_ELF_SEGMENTS],
    pub segment_count: usize,
}

unsafe fn read_full_fd_bounded(fd: i32, max_bytes: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut chunk = [0u8; PAGE_SIZE];
    loop {
        let n = crate::file_io::read(fd, chunk.as_mut_ptr(), chunk.len());
        if n < 0 {
            return Err(EIO);
        }
        if n == 0 {
            break;
        }
        let count = n as usize;
        if out.len().saturating_add(count) > max_bytes {
            return Err(ENOMEM);
        }
        out.extend_from_slice(&chunk[..count]);
    }
    Ok(out)
}

pub(crate) unsafe fn inspect_spawn_binary(path: *const u8) -> Result<SpawnBinaryOutcome, i32> {
    if path.is_null() {
        return Err(EFAULT);
    }
    let mut kpath = [0u8; 257];
    let path_len = crate::process::copy_user_cstr(path, &mut kpath, 256)?;
    if path_len == 0 {
        return Err(ENOENT);
    }
    let mut path_bytes = Vec::with_capacity(path_len);
    path_bytes.extend_from_slice(&kpath[..path_len]);
    let mut outcome = SpawnBinaryOutcome {
        path_bytes,
        exit_code: 0,
        e_type: ET_EXEC,
        entry_point: 0,
        min_vaddr: 0,
        max_vaddr: 0,
        tls: None,
        relro: None,
        raw_alloc: core::ptr::null_mut(),
        image_base: core::ptr::null_mut(),
        image_size: 0,
        mapped_entry: 0,
        segments: [EMPTY_ELF_SEGMENT; MAX_ELF_SEGMENTS],
        segment_count: 0,
    };
    let fd = crate::file_io::open(path, 0);
    if fd >= 0 {
        let read_res = read_full_fd_bounded(fd, MAX_SPAWN_BINARY_BYTES);
        let close_rc = crate::file_io::close(fd);
        debug_assert_eq!(close_rc, 0);
        let file_bytes = read_res?;
        if file_bytes.len() >= 4 && file_bytes[..4] == ELF_MAGIC {
            let loaded = load_and_stage_elf64_image(&file_bytes)?;
            outcome.e_type = loaded.info.e_type;
            outcome.entry_point = loaded.info.entry_point;
            outcome.min_vaddr = loaded.info.min_vaddr;
            outcome.max_vaddr = loaded.info.max_vaddr;
            outcome.tls = loaded.info.tls;
            outcome.relro = loaded.info.relro;
            outcome.raw_alloc = loaded.raw_alloc;
            outcome.image_base = loaded.image_base;
            outcome.image_size = loaded.image_size;
            outcome.mapped_entry = loaded.mapped_entry;
            outcome.segments = loaded.segments;
            outcome.segment_count = loaded.segment_count;
        }
    }
    Ok(outcome)
}
