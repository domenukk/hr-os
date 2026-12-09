//! Page-table & VMA backend split cleanly across:
//! - Ring-0 bare-metal kernel (`not(test), not(feature = "servo_user")`): `hr_vma_*` / `hr_protect_pages`
//! - Ring-3 `servo_user` (`not(test), feature = "servo_user"`): POSIX `syscall` (`SYS_MMAP`/`MPROTECT`/`MUNMAP`/`MADVISE`)
//! - Host unit tests (`test`): Linux `syscall` backing for `VMA_RESERVE_BASE..VMA_RESERVE_END`

#[cfg(any(test, feature = "servo_user"))]
use super::memory_mmap::{MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, PROT_NONE};

#[cfg(all(not(test), not(feature = "servo_user")))]
mod ring0 {
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOW_ARENA_REGISTERED: AtomicBool = AtomicBool::new(false);

    extern "C" {
        fn hr_get_active_pml4() -> i64;
        fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
        fn hr_vma_commit_pages_ext(
            pml4: i64,
            vaddr: u64,
            len: usize,
            prot: i32,
            zero_existing: bool,
            user_accessible: bool,
        ) -> i32;
        fn hr_vma_unmap_pages(pml4: i64, vaddr: u64, len: usize) -> i32;
        fn hr_madvise_dontneed_pages(pml4: i64, vaddr: u64, len: usize) -> i32;
        fn hr_register_low4g_mmap_arena(start: u64, end: u64);
    }

    #[inline]
    pub(super) unsafe fn register_low4g_arena_once(start: usize, end: usize) {
        if !LOW_ARENA_REGISTERED.swap(true, Ordering::AcqRel) {
            hr_register_low4g_mmap_arena(start as u64, end as u64);
        }
    }

    #[inline]
    pub(super) unsafe fn active_pml4() -> i64 {
        hr_get_active_pml4()
    }

    #[inline]
    pub(super) unsafe fn reserve(_vaddr: usize, _len: usize) -> bool {
        true
    }

    #[inline]
    pub(super) unsafe fn commit_pages(
        pml4: i64,
        vaddr: u64,
        len: usize,
        prot: i32,
        zero_existing: bool,
    ) -> i32 {
        let user_accessible = crate::process::is_ring3_context_active();
        hr_vma_commit_pages_ext(pml4, vaddr, len, prot, zero_existing, user_accessible)
    }

    #[inline]
    pub(super) unsafe fn unmap_pages(pml4: i64, vaddr: u64, len: usize) -> i32 {
        hr_vma_unmap_pages(pml4, vaddr, len)
    }

    #[inline]
    pub(super) unsafe fn protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32 {
        hr_protect_pages(pml4, vaddr, len, prot)
    }

    #[inline]
    pub(super) unsafe fn madvise_dontneed(pml4: i64, vaddr: u64, len: usize) -> i32 {
        hr_madvise_dontneed_pages(pml4, vaddr, len)
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
mod ring3_user {
    use super::*;

    const MADV_DONTNEED: i32 = 4;

    #[cfg(target_arch = "x86_64")]
    const SYS_MMAP: usize = 9;
    #[cfg(target_arch = "x86_64")]
    const SYS_MPROTECT: usize = 10;
    #[cfg(target_arch = "x86_64")]
    const SYS_MUNMAP: usize = 11;
    #[cfg(target_arch = "x86_64")]
    const SYS_MADVISE: usize = 28;

    #[cfg(target_arch = "aarch64")]
    const SYS_MMAP: usize = 222;
    #[cfg(target_arch = "aarch64")]
    const SYS_MPROTECT: usize = 226;
    #[cfg(target_arch = "aarch64")]
    const SYS_MUNMAP: usize = 215;
    #[cfg(target_arch = "aarch64")]
    const SYS_MADVISE: usize = 233;

    #[cfg(target_arch = "x86_64")]
    #[inline]
    unsafe fn user_sys_mmap(addr: usize, len: usize, prot: i32, flags: i32) -> isize {
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot as usize,
            in("r10") flags as usize,
            in("r8") -1isize,
            in("r9") 0usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
        ret
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn user_sys_mmap(addr: usize, len: usize, prot: i32, flags: i32) -> isize {
        let ret: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") SYS_MMAP,
            inlateout("x0") addr as isize => ret,
            in("x1") len,
            in("x2") prot as usize,
            in("x3") flags as usize,
            in("x4") -1isize,
            in("x5") 0usize,
            options(nostack),
        );
        ret
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    unsafe fn user_sys_mprotect(addr: usize, len: usize, prot: i32) -> i32 {
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MPROTECT => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn user_sys_mprotect(addr: usize, len: usize, prot: i32) -> i32 {
        let ret: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") SYS_MPROTECT,
            inlateout("x0") addr as isize => ret,
            in("x1") len,
            in("x2") prot as usize,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    unsafe fn user_sys_munmap(addr: usize, len: usize) -> i32 {
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn user_sys_munmap(addr: usize, len: usize) -> i32 {
        let ret: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") SYS_MUNMAP,
            inlateout("x0") addr as isize => ret,
            in("x1") len,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    unsafe fn user_sys_madvise(addr: usize, len: usize, advice: i32) -> i32 {
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MADVISE => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") advice as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    unsafe fn user_sys_madvise(addr: usize, len: usize, advice: i32) -> i32 {
        let ret: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") SYS_MADVISE,
            inlateout("x0") addr as isize => ret,
            in("x1") len,
            in("x2") advice as usize,
            options(nostack),
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[inline]
    pub(super) unsafe fn register_low4g_arena_once(_start: usize, _end: usize) {}

    /// Non-zero sentinel so callers forward `mprotect`/`madvise` through `syscall` without reading `CR3`.
    #[inline]
    pub(super) unsafe fn active_pml4() -> i64 {
        1
    }

    #[inline]
    pub(super) unsafe fn reserve(vaddr: usize, len: usize) -> bool {
        let ret = user_sys_mmap(
            vaddr,
            len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
        );
        ret == vaddr as isize
    }

    #[inline]
    pub(super) unsafe fn commit_pages(
        _pml4: i64,
        vaddr: u64,
        len: usize,
        prot: i32,
        zero_existing: bool,
    ) -> i32 {
        let addr = vaddr as usize;
        if prot == PROT_NONE {
            let ret = user_sys_mmap(
                addr,
                len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
            );
            return if ret == addr as isize { 0 } else { -1 };
        }
        if zero_existing {
            let ret = user_sys_mmap(addr, len, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED);
            if ret == addr as isize {
                0
            } else {
                -1
            }
        } else {
            user_sys_mprotect(addr, len, prot)
        }
    }

    #[inline]
    pub(super) unsafe fn unmap_pages(_pml4: i64, vaddr: u64, len: usize) -> i32 {
        user_sys_munmap(vaddr as usize, len)
    }

    #[inline]
    pub(super) unsafe fn protect_pages(_pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32 {
        user_sys_mprotect(vaddr as usize, len, prot)
    }

    #[inline]
    pub(super) unsafe fn madvise_dontneed(_pml4: i64, vaddr: u64, len: usize) -> i32 {
        user_sys_madvise(vaddr as usize, len, MADV_DONTNEED)
    }
}

#[cfg(test)]
use host_test as active;
#[cfg(all(not(test), not(feature = "servo_user")))]
use ring0 as active;
#[cfg(all(not(test), feature = "servo_user"))]
use ring3_user as active;

#[inline]
pub(super) unsafe fn register_low4g_arena_once(start: usize, end: usize) {
    active::register_low4g_arena_once(start, end);
}

#[inline]
pub(super) unsafe fn active_pml4() -> i64 {
    active::active_pml4()
}

#[inline]
pub(super) unsafe fn vma_backend_reserve(vaddr: usize, len: usize) -> bool {
    active::reserve(vaddr, len)
}

#[inline]
pub(super) unsafe fn vma_backend_commit_pages(
    pml4: i64,
    vaddr: u64,
    len: usize,
    prot: i32,
    zero_existing: bool,
) -> i32 {
    active::commit_pages(pml4, vaddr, len, prot, zero_existing)
}

#[inline]
pub(super) unsafe fn vma_backend_unmap_pages(pml4: i64, vaddr: u64, len: usize) -> i32 {
    active::unmap_pages(pml4, vaddr, len)
}

#[inline]
pub(super) unsafe fn vma_backend_protect_pages(
    pml4: i64,
    vaddr: u64,
    len: usize,
    prot: i32,
) -> i32 {
    active::protect_pages(pml4, vaddr, len, prot)
}

#[inline]
pub(super) unsafe fn vma_backend_madvise_dontneed(pml4: i64, vaddr: u64, len: usize) -> i32 {
    active::madvise_dontneed(pml4, vaddr, len)
}

#[cfg(test)]
mod host_test {
    use super::*;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe fn host_linux_mmap(addr: usize, len: usize, prot: i32, flags: i32) -> isize {
        const SYS_MMAP: usize = 9;
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot as usize,
            in("r10") flags as usize,
            in("r8") -1isize,
            in("r9") 0usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        ret
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe fn host_linux_mprotect(addr: usize, len: usize, prot: i32) -> i32 {
        const SYS_MPROTECT: usize = 10;
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MPROTECT => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") prot as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe fn host_linux_munmap(addr: usize, len: usize) -> i32 {
        const SYS_MUNMAP: usize = 11;
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => ret,
            in("rdi") addr,
            in("rsi") len,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    unsafe fn host_linux_madvise(addr: usize, len: usize, advice: i32) -> i32 {
        const SYS_MADVISE: usize = 28;
        let mut ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MADVISE => ret,
            in("rdi") addr,
            in("rsi") len,
            in("rdx") advice as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        if ret == 0 {
            0
        } else {
            -1
        }
    }

    #[inline]
    pub(super) unsafe fn register_low4g_arena_once(_start: usize, _end: usize) {}

    #[inline]
    pub(super) unsafe fn active_pml4() -> i64 {
        0x1000
    }

    pub(super) unsafe fn reserve(vaddr: usize, len: usize) -> bool {
        const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
        let ret = host_linux_mmap(
            vaddr,
            len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE,
        );
        ret == vaddr as isize
    }

    pub(super) unsafe fn commit_pages(
        _pml4: i64,
        vaddr: u64,
        len: usize,
        prot: i32,
        zero_existing: bool,
    ) -> i32 {
        let addr = vaddr as usize;
        if prot == PROT_NONE {
            let ret = host_linux_mmap(
                addr,
                len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
            );
            return if ret == addr as isize { 0 } else { -1 };
        }
        if zero_existing {
            let ret = host_linux_mmap(addr, len, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED);
            if ret == addr as isize {
                0
            } else {
                -1
            }
        } else {
            host_linux_mprotect(addr, len, prot)
        }
    }

    pub(super) unsafe fn unmap_pages(_pml4: i64, vaddr: u64, len: usize) -> i32 {
        host_linux_munmap(vaddr as usize, len)
    }

    pub(super) unsafe fn protect_pages(_pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32 {
        host_linux_mprotect(vaddr as usize, len, prot)
    }

    pub(super) unsafe fn madvise_dontneed(_pml4: i64, vaddr: u64, len: usize) -> i32 {
        const MADV_DONTNEED: i32 = 4;
        host_linux_madvise(vaddr as usize, len, MADV_DONTNEED)
    }
}
