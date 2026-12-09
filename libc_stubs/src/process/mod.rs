//! Process management, Ring-3 `PTE_USER` `access_ok` enforcement, `posix_spawn`, and `waitpid`.

#[cfg(any(test, not(feature = "servo_user")))]
use core::sync::atomic::AtomicI64;
#[cfg(test)]
use core::sync::atomic::{AtomicBool, AtomicU64};
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use crate::errno_impl::*;

pub const USER_SPACE_LIMIT: u64 = 0x0000_7FFF_FFFF_FFFF;
#[cfg(target_arch = "x86_64")]
const X86_64_USER_SPACE_END: u64 = 1u64 << 47;
/// AArch64 48-bit `TTBR0_EL1` canonical user address space ceiling (`1 << 48`).
pub const AARCH64_USER_SPACE_END: u64 = 1u64 << 48;
/// AArch64 QEMU `virt` GICv2 + PL011 UART + virtio MMIO window `[0x0800_0000..0x1000_0000)`.
pub const AARCH64_MMIO_WINDOW_START: u64 = 0x0800_0000;
pub const AARCH64_MMIO_WINDOW_END: u64 = 0x1000_0000;
/// AArch64 EL1 kernel ELF, `.bss`, buddy allocator, and kernel arenas `[0x4000_0000..0xC000_0000)`.
pub const AARCH64_KERNEL_WINDOW_START: u64 = 0x4000_0000;
pub const AARCH64_KERNEL_WINDOW_END: u64 = 0xC000_0000;
const MIN_USER_ADDR: u64 = 4096;
/// Minimum virtual address permitted for Ring-3 user buffers (`4 MiB`).
pub const USER_ELF_MIN_VA: u64 = 0x0040_0000;

static RING3_SYSCALL_DEPTH: AtomicUsize = AtomicUsize::new(0);
#[cfg(not(feature = "servo_user"))]
static RING3_ACTIVE_SLOT: AtomicI64 = AtomicI64::new(0);
static RING3_ACTIVE_PID: AtomicI32 = AtomicI32::new(0);
#[cfg(any(
    test,
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(feature = "servo_user")
    )
))]
static RING3_ACTIVE_PML4: AtomicI64 = AtomicI64::new(0);

#[cfg(test)]
static TEST_RING3_USER_START: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_RING3_USER_END: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_RING3_USER_WRITABLE: AtomicBool = AtomicBool::new(false);

#[cfg(any(
    test,
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(feature = "servo_user")
    )
))]
pub(crate) struct Ring3ContextGuard {
    prev_pml4: i64,
    prev_slot: i64,
    prev_pid: i32,
}

#[cfg(any(
    test,
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(feature = "servo_user")
    )
))]
impl Ring3ContextGuard {
    #[inline]
    pub(crate) fn enter_with_slot_and_pid(user_pml4: i64, slot: i64, pid: i32) -> Self {
        let prev_pml4 = RING3_ACTIVE_PML4.swap(user_pml4, Ordering::AcqRel);
        let prev_slot = RING3_ACTIVE_SLOT.swap(slot, Ordering::AcqRel);
        let prev_pid = RING3_ACTIVE_PID.swap(pid, Ordering::AcqRel);
        RING3_SYSCALL_DEPTH.fetch_add(1, Ordering::AcqRel);
        Self {
            prev_pml4,
            prev_slot,
            prev_pid,
        }
    }
}

#[cfg(any(
    test,
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(feature = "servo_user")
    )
))]
impl Drop for Ring3ContextGuard {
    #[inline]
    fn drop(&mut self) {
        RING3_SYSCALL_DEPTH.fetch_sub(1, Ordering::AcqRel);
        RING3_ACTIVE_PID.store(self.prev_pid, Ordering::Release);
        RING3_ACTIVE_SLOT.store(self.prev_slot, Ordering::Release);
        RING3_ACTIVE_PML4.store(self.prev_pml4, Ordering::Release);
    }
}

/// Returns the active Ring-3 launch slot (`> 0`) if running inside an isolated Ring-3 child.
#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) fn active_ring3_slot() -> i64 {
    RING3_ACTIVE_SLOT.load(Ordering::Acquire)
}

/// Returns the active process PID (`RING3_ACTIVE_PID` in Ring-3, `hr_get_current_pid()`, or kernel PID `1`).
#[inline]
pub fn current_process_pid() -> i32 {
    let r3_pid = RING3_ACTIVE_PID.load(Ordering::Acquire);
    if r3_pid > 0 {
        return r3_pid;
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    unsafe {
        extern "C" {
            fn hr_get_current_pid() -> i64;
        }
        let cpu_pid = hr_get_current_pid();
        if cpu_pid > 0 && cpu_pid <= 65535 {
            return cpu_pid as i32;
        }
    }
    1
}

/// RAII SMAP guard invoking `hr_smap_stac()` before touching validated `PTE_USER` memory from
/// Ring 0 and unconditionally restoring `EFLAGS.AC = 0` via `hr_smap_clac()` on drop.
pub(crate) struct SmapUserAccessGuard {
    armed: bool,
}

impl SmapUserAccessGuard {
    #[inline]
    pub(crate) unsafe fn enter() -> Self {
        let armed = is_ring3_context_active();
        if armed {
            #[cfg(all(
                not(feature = "servo_user"),
                any(
                    test,
                    all(
                        target_os = "none",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            ))]
            {
                extern "C" {
                    fn hr_smap_stac();
                }
                hr_smap_stac();
            }
        }
        Self { armed }
    }
}

impl Drop for SmapUserAccessGuard {
    #[inline]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(all(
                not(feature = "servo_user"),
                any(
                    test,
                    all(
                        target_os = "none",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            ))]
            unsafe {
                extern "C" {
                    fn hr_smap_clac();
                }
                hr_smap_clac();
            }
        }
    }
}

/// Configures simulated Ring-3 slot and PID alongside user bounds for host unit tests.
#[cfg(test)]
pub fn set_ring3_slot_and_pid_for_test(slot: i64, pid: i32) {
    RING3_ACTIVE_SLOT.store(slot, Ordering::Release);
    RING3_ACTIVE_PID.store(pid, Ordering::Release);
}

/// Returns `true` when the active execution context is a Ring-3 user process.
#[inline]
pub fn is_ring3_context_active() -> bool {
    #[cfg(any(test, feature = "servo_user"))]
    {
        RING3_SYSCALL_DEPTH.load(Ordering::Acquire) > 0
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        if RING3_SYSCALL_DEPTH.load(Ordering::Acquire) > 0 {
            return true;
        }
        #[cfg(all(
            target_os = "none",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        unsafe {
            extern "C" {
                fn hr_is_ring3_context_active() -> i64;
            }
            if hr_is_ring3_context_active() != 0 {
                return true;
            }
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            extern "C" {
                fn hr_get_active_pml4() -> i64;
            }
            let active_pml4 = hr_get_active_pml4();
            let pool_start = libhr_common::kernel_layout::MEM_USER_PML4_POOL as i64;
            let pool_end = pool_start + (libhr_common::kernel_layout::MAX_USER_PML4 * 4096) as i64;
            if (pool_start..pool_end).contains(&active_pml4) {
                return true;
            }
        }
        false
    }
}

/// Configures simulated Ring-3 syscall context and permitted `PTE_USER` range for host unit tests.
#[cfg(test)]
pub fn set_ring3_syscall_context_for_test(
    active: bool,
    user_start: u64,
    user_end: u64,
    writable: bool,
) {
    TEST_RING3_USER_START.store(user_start, Ordering::Release);
    TEST_RING3_USER_END.store(user_end, Ordering::Release);
    TEST_RING3_USER_WRITABLE.store(writable, Ordering::Release);
    RING3_SYSCALL_DEPTH.store(usize::from(active), Ordering::Release);
}

#[inline]
const fn span_overlaps_window(
    addr: u64,
    end_addr: u64,
    len: u64,
    win_start: u64,
    win_end: u64,
) -> bool {
    if len == 0 {
        addr >= win_start && addr < win_end
    } else {
        addr < win_end && end_addr > win_start
    }
}

/// Architecture-pure AArch64 `access_ok` validator enforcing overflow-free `addr.checked_add(len)`,
/// NULL-page rejection (`< 0x1000`), 48-bit canonical ceiling (`< (1 << 48)`), and strict `EL0`
/// exclusion of GIC/UART MMIO (`[0x0800_0000..0x1000_0000)`), microkernel tables, and kernel
/// ELF/BSS/buddy/arenas (`[0x4000_0000..0xC000_0000)`) when `require_user_bit` is `true`.
#[inline]
pub const fn validate_aarch64_access_ok(addr: u64, len: u64, require_user_bit: bool) -> bool {
    if addr < MIN_USER_ADDR || addr >= AARCH64_USER_SPACE_END {
        return false;
    }
    let Some(end_addr) = addr.checked_add(len) else {
        return false;
    };
    if end_addr > AARCH64_USER_SPACE_END {
        return false;
    }
    if require_user_bit {
        if addr < USER_ELF_MIN_VA {
            return false;
        }
        let ktw_start = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_START as u64;
        let ktw_end = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_END as u64;
        if span_overlaps_window(addr, end_addr, len, ktw_start, ktw_end)
            || span_overlaps_window(
                addr,
                end_addr,
                len,
                AARCH64_MMIO_WINDOW_START,
                AARCH64_MMIO_WINDOW_END,
            )
            || span_overlaps_window(
                addr,
                end_addr,
                len,
                AARCH64_KERNEL_WINDOW_START,
                AARCH64_KERNEL_WINDOW_END,
            )
        {
            return false;
        }
    }
    true
}

/// Validates `[addr, addr + len)` for `Ring-0` (`is_ring3 == false`) or `Ring-3` (`is_ring3 == true`).
///
/// When `is_ring3` is `true`, rejects kernel/supervisor windows (`< USER_ELF_MIN_VA` and
/// `KERNEL_TABLE_WINDOW_START..KERNEL_TABLE_WINDOW_END`, plus AArch64 MMIO/kernel regions) and
/// passes `require_user_bit = true` (with the active `user_pml4`) to `hr_check_user_range`.
///
/// # Safety
/// On bare-metal `x86_64`, the active `CR3` / `user_pml4` page tables must be initialized.
#[inline]
pub unsafe fn check_access_ok_for_mode(
    addr: u64,
    len: u64,
    _writable: bool,
    is_ring3: bool,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    let arch_limit = X86_64_USER_SPACE_END;
    #[cfg(not(target_arch = "x86_64"))]
    let arch_limit = AARCH64_USER_SPACE_END;

    if addr < MIN_USER_ADDR || addr >= arch_limit {
        return false;
    }
    let Some(end_addr) = addr.checked_add(len) else {
        return false;
    };
    if end_addr > arch_limit {
        return false;
    }
    if is_ring3 {
        if addr < USER_ELF_MIN_VA {
            return false;
        }
        let ktw_start = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_START as u64;
        let ktw_end = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_END as u64;
        if span_overlaps_window(addr, end_addr, len, ktw_start, ktw_end) {
            return false;
        }
    }
    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
    {
        extern "C" {
            fn hr_get_active_pml4() -> i64;
            fn hr_check_user_range(
                pml4: i64,
                vaddr: u64,
                len: usize,
                writable: bool,
                require_user_bit: bool,
            ) -> bool;
        }
        let Ok(len_usize) = usize::try_from(len) else {
            return false;
        };
        let pml4 = if is_ring3 {
            let explicit = RING3_ACTIVE_PML4.load(Ordering::Acquire);
            if explicit != 0 {
                explicit
            } else {
                hr_get_active_pml4()
            }
        } else {
            0
        };
        hr_check_user_range(pml4, addr, len_usize, _writable, is_ring3)
    }
    #[cfg(all(not(test), feature = "servo_user", target_arch = "x86_64"))]
    {
        true
    }
    #[cfg(test)]
    {
        if is_ring3 {
            let u_start = TEST_RING3_USER_START.load(Ordering::Acquire);
            let u_end = TEST_RING3_USER_END.load(Ordering::Acquire);
            let u_writable = TEST_RING3_USER_WRITABLE.load(Ordering::Acquire);
            if u_start == 0
                || u_end <= u_start
                || addr < u_start
                || end_addr > u_end
                || (_writable && !u_writable)
            {
                return false;
            }
        }
        true
    }
    #[cfg(all(not(test), not(target_arch = "x86_64")))]
    {
        len <= usize::MAX as u64 && validate_aarch64_access_ok(addr, len, is_ring3)
    }
}

#[inline]
unsafe fn access_ok_impl(addr: u64, len: u64, writable: bool) -> bool {
    check_access_ok_for_mode(addr, len, writable, is_ring3_context_active())
}

#[inline]
pub(crate) unsafe fn access_ok_read(addr: u64, len: u64) -> bool {
    access_ok_impl(addr, len, false)
}

#[inline]
pub(crate) unsafe fn access_ok_write(addr: u64, len: u64) -> bool {
    access_ok_impl(addr, len, true)
}

/// Checks whether `[addr, addr + len)` is readable in the active privilege mode.
///
/// # Safety
/// Active hardware page tables must be initialized on bare-metal `x86_64`.
#[inline]
pub unsafe fn access_ok(addr: u64, len: u64) -> bool {
    access_ok_read(addr, len)
}

/// Validates a NUL-terminated C string in user memory up to `max_len` bytes (including NUL).
///
/// # Safety
/// `addr` is checked page-by-page via `access_ok_read` before each byte load; mapped memory must not concurrently unmap.
pub unsafe fn access_ok_string(addr: *const u8, max_len: usize) -> Option<usize> {
    if addr.is_null() || max_len == 0 {
        return None;
    }
    let start = addr as u64;
    let mut offset = 0usize;
    while offset < max_len {
        let cur = start.checked_add(offset as u64)?;
        let page_rem = (4096 - ((cur as usize) & 4095)).min(max_len - offset);
        if !access_ok_read(cur, page_rem as u64) {
            return None;
        }
        {
            let _smap = SmapUserAccessGuard::enter();
            for j in 0..page_rem {
                if *addr.add(offset + j) == 0 {
                    return Some(offset + j + 1);
                }
            }
        }
        offset += page_rem;
    }
    None
}

#[inline]
pub(crate) unsafe fn access_ok_cstr(ptr: *const u8, max_scan: usize) -> bool {
    access_ok_string(ptr, max_scan).is_some()
}

/// Copies `len` bytes from `src_user` into kernel buffer `dst` after `access_ok_read` validation,
/// bracketing Ring-3 user-page reads with `hr_smap_stac()` / `hr_smap_clac()`.
///
/// # Safety
/// `dst` must be valid for writes of `len` bytes and non-overlapping with `src_user`.
pub unsafe fn copy_from_user(dst: *mut u8, src_user: *const u8, len: usize) -> Result<(), i32> {
    if len > 0 {
        if dst.is_null() || !access_ok_read(src_user as u64, len as u64) {
            return Err(EFAULT);
        }
        let _smap = SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping(src_user, dst, len);
    }
    Ok(())
}

/// Copies `len` bytes from kernel buffer `src` into `dst_user` after `access_ok_write` validation,
/// bracketing Ring-3 user-page writes with `hr_smap_stac()` / `hr_smap_clac()`.
///
/// # Safety
/// `src` must be valid for reads of `len` bytes and non-overlapping with `dst_user`.
pub unsafe fn copy_to_user(dst_user: *mut u8, src: *const u8, len: usize) -> Result<(), i32> {
    if len > 0 {
        if src.is_null() || !access_ok_write(dst_user as u64, len as u64) {
            return Err(EFAULT);
        }
        let _smap = SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping(src, dst_user, len);
    }
    Ok(())
}

/// Validates and copies a NUL-terminated user C string into `out` under `SmapUserAccessGuard`,
/// always NUL-terminating `out[len] = 0` and returning the copied byte length excluding the NUL.
///
/// # Safety
/// `src` is validated page-by-page via `access_ok_string` before reading; `out` must be non-empty.
pub(crate) unsafe fn copy_user_cstr(
    src: *const u8,
    out: &mut [u8],
    max_scan: usize,
) -> Result<usize, i32> {
    if src.is_null() || out.is_empty() || max_scan == 0 {
        return Err(EFAULT);
    }
    let Some(with_nul) = access_ok_string(src, max_scan) else {
        return Err(EFAULT);
    };
    let str_len = with_nul.saturating_sub(1).min(out.len() - 1);
    if str_len > 0 {
        copy_from_user(out.as_mut_ptr(), src, str_len)?;
    }
    out[str_len] = 0;
    Ok(str_len)
}

/// # Safety
/// Safe C-ABI query returning the calling process PID.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getpid() -> i32 {
    current_process_pid()
}

/// # Safety
/// Safe C-ABI query returning the calling pthread's Linux TID.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gettid() -> i32 {
    crate::pthread::current_linux_tid() as i32
}

/// # Safety
/// Safe C-ABI stub returning parent PID `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getppid() -> i32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning UID `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getuid() -> u32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning effective UID `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn geteuid() -> u32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning GID `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getgid() -> u32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning effective GID `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getegid() -> u32 {
    0
}

/// # Safety
/// Registers a synthetic child process entry in `CHILD_PROC_TABLE`, or fails with `-EAGAIN`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fork() -> i32 {
    let pid = register_child_spawn(b"forked_child", 0, 0);
    if pid < 0 {
        set_errno_ret(-pid)
    } else {
        pid
    }
}

/// # Safety
/// `pathname`, `argv`, and `envp` are validated via `access_ok_*` before dereference.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn execve(
    pathname: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i32 {
    if access_ok_string(pathname, 256).is_none() {
        return set_errno_ret(EFAULT);
    }
    if (!argv.is_null() && !access_ok_read(argv as u64, 8))
        || (!envp.is_null() && !access_ok_read(envp as u64, 8))
    {
        return set_errno_ret(EFAULT);
    }
    match inspect_spawn_binary(pathname) {
        Ok(outcome) => {
            let raw_alloc = outcome.raw_alloc;
            let image_base = outcome.image_base;
            let image_size = outcome.image_size;
            let child_pid = register_child_spawn_with_segments(ChildSpawnSpec {
                name: &outcome.path_bytes,
                exit_code: outcome.exit_code,
                e_type: outcome.e_type,
                entry_point: outcome.entry_point,
                min_vaddr: outcome.min_vaddr,
                max_vaddr: outcome.max_vaddr,
                tls: outcome.tls,
                relro: outcome.relro,
                raw_alloc,
                image_base,
                image_size,
                mapped_entry: outcome.mapped_entry,
                segments: outcome.segments,
                segment_count: outcome.segment_count,
            });
            if child_pid < 0 {
                free_elf64_loaded_allocation(raw_alloc, image_base, image_size);
                return set_errno_ret(-child_pid);
            }
            0
        }
        Err(err) => set_errno_ret(err),
    }
}

/// # Safety
/// Delegates to `execve` with `envp = NULL`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn execvp(file: *const u8, argv: *const *const u8) -> i32 {
    execve(file, argv, core::ptr::null())
}

/// # Safety
/// `status`, if non-null, must be writable for 4 bytes (`access_ok_write`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32 {
    if !status.is_null() && !access_ok_write(status as u64, 4) {
        return set_errno_ret(EFAULT);
    }
    for proc_entry in crate::static_mut(&raw mut CHILD_PROC_TABLE).iter_mut() {
        if proc_entry.active && (pid == -1 || pid == 0 || proc_entry.pid == pid) {
            if (options & 1) != 0 && !core::ptr::read_volatile(&proc_entry.exited) {
                let yield_rc = crate::pthread::sched_yield();
                debug_assert_eq!(yield_rc, 0);
                if !core::ptr::read_volatile(&proc_entry.exited) {
                    return 0;
                }
            }
            let th = proc_entry.thread_handle;
            if th != 0 {
                let join_rc = crate::pthread::pthread_join(
                    th as crate::pthread::PthreadT,
                    core::ptr::null_mut(),
                );
                debug_assert_eq!(join_rc, 0);
                proc_entry.thread_handle = 0;
            }
            let reaped_pid = proc_entry.pid;
            let exit_status = core::ptr::read_volatile(&proc_entry.exit_status);
            free_elf64_loaded_allocation(
                proc_entry.raw_alloc,
                proc_entry.image_base,
                proc_entry.image_size,
            );
            *proc_entry = EMPTY_CHILD_PROC;
            if !status.is_null() {
                let _smap = SmapUserAccessGuard::enter();
                *status = exit_status;
            }
            let _killed = crate::kernel_proc::kernel_proc_kill(reaped_pid as u32);
            return reaped_pid;
        }
    }
    set_errno_ret(ECHILD)
}

/// # Safety
/// `status` and `rusage`, if non-null, must point to writable user buffers.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wait4(pid: i32, status: *mut i32, options: i32, rusage: *mut u8) -> i32 {
    if !status.is_null() && !access_ok_write(status as u64, 4) {
        return set_errno_ret(EFAULT);
    }
    if !rusage.is_null() {
        if !access_ok_write(rusage as u64, 144) {
            return set_errno_ret(EFAULT);
        }
        let ru_rc = getrusage(0, rusage);
        debug_assert_eq!(ru_rc, 0);
    }
    waitpid(pid, status, options)
}

/// # Safety
/// Terminates the calling bare-metal pthread and never returns.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn _exit(status: i32) -> ! {
    let mut buf = [0u8; 10];
    crate::serial_write(b"\r\n[_exit] status=");
    crate::serial_write(crate::format_u32(status as u32, &mut buf));
    crate::serial_write(b" slot=");
    crate::serial_write(crate::format_u32(
        crate::pthread::CURRENT_SLOT as u32,
        &mut buf,
    ));
    crate::serial_write(b"\r\n");
    crate::pthread::kill_current_thread();
}

/// # Safety
/// Terminates the calling bare-metal pthread and never returns.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn exit(status: i32) -> ! {
    _exit(status)
}

/// # Safety
/// Unwinds via thread recovery `longjmp` if armed, otherwise terminates the current thread.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mozalloc_abort(msg: *const u8) -> ! {
    mozalloc_abort_impl(msg)
}

/// # Safety
/// `--wrap=mozalloc_abort` entry point; terminates or unwinds the current thread.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wrap_mozalloc_abort(msg: *const u8) -> ! {
    mozalloc_abort_impl(msg)
}

unsafe fn mozalloc_abort_impl(msg: *const u8) -> ! {
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < crate::pthread::MAX_THREADS && crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] {
        crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] = false;
        crate::pthread::thread_longjmp(crate::cpp_stubs::EXCEPTION_RECOVERY[slot].as_ptr(), 1);
    }
    crate::serial_write(b"[libc_stubs] mozalloc_abort: ");
    if !msg.is_null() {
        let len = crate::string::strlen(msg).min(256);
        crate::serial_write(core::slice::from_raw_parts(msg, len));
    } else {
        crate::serial_write(b"<null>");
    }
    crate::serial_write(b" (killing thread)\r\n");
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let log_lr = |label: &[u8], val: u64| {
            crate::serial_write(label);
            let mut buf = [b'0'; 18];
            buf[0] = b'0';
            buf[1] = b'x';
            for idx in 0..16 {
                buf[2 + idx] = HEX[((val >> (60 - idx * 4)) & 0xf) as usize];
            }
            crate::serial_write(&buf);
            crate::serial_write(b"\r\n");
        };
        let mut fp: u64;
        let mut lr: u64;
        core::arch::asm!("mov {0}, x29; mov {1}, x30", out(reg) fp, out(reg) lr, options(nostack, readonly));
        log_lr(b"  bt[0] lr=", lr);
        let mut i = 1usize;
        while i < 10 && fp >= 0x1000 && (fp & 7) == 0 && fp < 0x0001_0000_0000_0000 {
            let next_fp = core::ptr::read_volatile(fp as *const u64);
            let saved_lr = core::ptr::read_volatile((fp + 8) as *const u64);
            log_lr(b"  bt lr=", saved_lr);
            if next_fp <= fp {
                break;
            }
            fp = next_fp;
            i += 1;
        }
    }
    crate::pthread::hr_kill_current_thread();
}

unsafe fn moz_report_common(prefix: &[u8], msg: *const u8, file: *const u8, line: i32) {
    crate::serial_write(prefix);
    if !msg.is_null() {
        crate::serial_write(core::slice::from_raw_parts(msg, crate::string::strlen(msg)));
    }
    crate::serial_write(b" at ");
    if !file.is_null() {
        crate::serial_write(core::slice::from_raw_parts(
            file,
            crate::string::strlen(file),
        ));
    }
    crate::serial_write(b":");
    let mut buf = [0u8; 10];
    crate::serial_write(crate::format_u32(line as u32, &mut buf));
    crate::serial_write(b"\r\n");
}

/// # Safety
/// `msg` and `file`, when non-null, must be valid NUL-terminated C strings.
#[cfg_attr(not(test), export_name = "MOZ_ReportAssertionFailure")]
pub unsafe extern "C" fn c_abi_moz_report_assertion_failure(
    msg: *const u8,
    file: *const u8,
    line: i32,
) {
    moz_report_common(b"[MOZ_ASSERT] ", msg, file, line);
}

/// # Safety
/// `msg` and `file`, when non-null, must be valid NUL-terminated C strings.
#[cfg_attr(not(test), export_name = "MOZ_ReportCrash")]
pub unsafe extern "C" fn c_abi_moz_report_crash(msg: *const u8, file: *const u8, line: i32) {
    moz_report_common(b"[MOZ_CRASH] ", msg, file, line);
}

unsafe fn abort_impl() -> ! {
    let slot = crate::pthread::CURRENT_SLOT;
    let mut buf = [0u8; 10];
    crate::serial_write(b"[ABORT] slot=");
    crate::serial_write(crate::format_u32(slot as u32, &mut buf));
    crate::serial_write(b" stack:\r\n");
    let rsp: usize = crate::get_sp();
    for i in 0..32 {
        let ptr = *((rsp + i * 8) as *const usize);
        if ptr > 0x100000 && ptr < 0x20000000 {
            crate::serial_write(b"  [stk] 0x");
            crate::pthread::print_hex(ptr as u64);
            crate::serial_write(b"\r\n");
        }
    }
    if slot < crate::pthread::MAX_THREADS && crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] {
        crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] = false;
        crate::pthread::thread_longjmp(crate::cpp_stubs::EXCEPTION_RECOVERY[slot].as_ptr(), 1);
    }
    crate::serial_log(b"abort: killing thread (no recovery)\r\n");
    crate::pthread::hr_kill_current_thread();
}

/// # Safety
/// Unwinds or terminates the calling bare-metal thread without returning.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn abort() -> ! {
    abort_impl()
}

/// # Safety
/// `--wrap=abort` entry point; unwinds or terminates the calling bare-metal thread.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wrap_abort() -> ! {
    abort_impl()
}

/// # Safety
/// `_func` is not dereferenced on bare metal; returns `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn atexit(_func: *const u8) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setpgid(_pid: i32, _pgid: i32) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning session ID `1`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setsid() -> i32 {
    1
}

/// # Safety
/// Safe C-ABI variadic `prctl` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn prctl(_option: i32, _args: ...) -> i32 {
    0
}

pub const RLIMIT_DATA: i32 = 2;
pub const RLIMIT_STACK: i32 = 3;
pub const RLIMIT_CORE: i32 = 4;
pub const RLIMIT_RSS: i32 = 5;
pub const RLIMIT_NOFILE: i32 = 7;
pub const RLIMIT_AS: i32 = 9;
pub const RLIM_INFINITY: u64 = u64::MAX;
const DEFAULT_STACK_RLIMIT_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_NOFILE_RLIMIT: u64 = 1024;

/// # Safety
/// `rlim`, when non-null, must point to 16 writable bytes (`struct rlimit`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getrlimit(resource: i32, rlim: *mut [u64; 2]) -> i32 {
    if !rlim.is_null() {
        let pair = match resource {
            RLIMIT_STACK => [DEFAULT_STACK_RLIMIT_BYTES, DEFAULT_STACK_RLIMIT_BYTES],
            RLIMIT_CORE => [0, 0],
            RLIMIT_NOFILE => [DEFAULT_NOFILE_RLIMIT, DEFAULT_NOFILE_RLIMIT],
            RLIMIT_AS | RLIMIT_DATA | RLIMIT_RSS => [RLIM_INFINITY, RLIM_INFINITY],
            _ => [RLIM_INFINITY, RLIM_INFINITY],
        };
        core::ptr::write_unaligned(rlim, pair);
    }
    0
}

/// # Safety
/// `rlim`, when non-null, must point to 16 writable bytes (`struct rlimit64`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getrlimit64(resource: i32, rlim: *mut [u64; 2]) -> i32 {
    getrlimit(resource, rlim)
}

/// # Safety
/// `_rlim` is not dereferenced; returns `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setrlimit(_resource: i32, _rlim: *const [u64; 2]) -> i32 {
    0
}

/// # Safety
/// `usage`, when non-null, must be writable for 144 bytes (`struct rusage`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getrusage(_who: i32, usage: *mut u8) -> i32 {
    if !usage.is_null() {
        core::ptr::write_bytes(usage, 0, 144);
    }
    0
}

/// # Safety
/// `result`, when non-null, must point to a writable `*mut u8`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getpwuid_r(
    _uid: u32,
    _pwd: *mut u8,
    _buf: *mut u8,
    _buflen: usize,
    result: *mut *mut u8,
) -> i32 {
    if !result.is_null() {
        *result = core::ptr::null_mut();
    }
    0
}

const _SC_PAGESIZE: i32 = 30;
const _SC_NPROCESSORS_ONLN: i32 = 84;
const _SC_NPROCESSORS_CONF: i32 = 83;
const _SC_CLK_TCK: i32 = 2;
const _SC_GETPW_R_SIZE_MAX: i32 = 70;
const _SC_GETGR_R_SIZE_MAX: i32 = 69;

/// # Safety
/// Safe C-ABI `sysconf` query.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sysconf(name: i32) -> i64 {
    match name {
        _SC_PAGESIZE => 4096,
        _SC_NPROCESSORS_ONLN | _SC_NPROCESSORS_CONF => 1,
        _SC_CLK_TCK => 100,
        _SC_GETPW_R_SIZE_MAX | _SC_GETGR_R_SIZE_MAX => 1024,
        _ => -1,
    }
}

/// # Safety
/// `path` must point to a NUL-terminated C path string; `pid_out`, if non-null, must be writable.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawn(
    pid_out: *mut i32,
    path: *const u8,
    _file_actions: *const u8,
    _attrp: *const u8,
    _argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    if !pid_out.is_null() && !access_ok_write(pid_out as u64, 4) {
        *crate::__errno_location() = EFAULT;
        return EFAULT;
    }
    if access_ok_string(path, 256).is_none() {
        *crate::__errno_location() = EFAULT;
        return EFAULT;
    }
    match inspect_spawn_binary(path) {
        Ok(outcome) => {
            let raw_alloc = outcome.raw_alloc;
            let image_base = outcome.image_base;
            let image_size = outcome.image_size;
            let child_pid = register_child_spawn_with_segments(ChildSpawnSpec {
                name: &outcome.path_bytes,
                exit_code: outcome.exit_code,
                e_type: outcome.e_type,
                entry_point: outcome.entry_point,
                min_vaddr: outcome.min_vaddr,
                max_vaddr: outcome.max_vaddr,
                tls: outcome.tls,
                relro: outcome.relro,
                raw_alloc,
                image_base,
                image_size,
                mapped_entry: outcome.mapped_entry,
                segments: outcome.segments,
                segment_count: outcome.segment_count,
            });
            if child_pid < 0 {
                let err = -child_pid;
                free_elf64_loaded_allocation(raw_alloc, image_base, image_size);
                *crate::__errno_location() = err;
                return err;
            }
            if !pid_out.is_null() {
                let _smap = SmapUserAccessGuard::enter();
                *pid_out = child_pid;
            }
            0
        }
        Err(err) => {
            *crate::__errno_location() = err;
            err
        }
    }
}

/// # Safety
/// `path` must point to a NUL-terminated C path string; `pid_out`, if non-null, must be writable.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnp(
    pid_out: *mut i32,
    path: *const u8,
    file_actions: *const u8,
    attrp: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i32 {
    posix_spawn(pid_out, path, file_actions, attrp, argv, envp)
}

/// # Safety
/// `_attr` may be null or a `posix_spawnattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnattr_init(_attr: *mut u8) -> i32 {
    0
}

/// # Safety
/// `_attr` may be null or a `posix_spawnattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnattr_setflags(_attr: *mut u8, _flags: i16) -> i32 {
    0
}

/// # Safety
/// `_file_actions` may be null or a `posix_spawn_file_actions_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawn_file_actions_init(_file_actions: *mut u8) -> i32 {
    0
}

/// # Safety
/// `_file_actions` may be null or a `posix_spawn_file_actions_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawn_file_actions_adddup2(
    _file_actions: *mut u8,
    _fildes: i32,
    _newfildes: i32,
) -> i32 {
    0
}

/// # Safety
/// `_termios_p` is not dereferenced; returns `-1` (`ENOTTY`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn tcgetattr(_fd: i32, _termios_p: *mut u8) -> i32 {
    set_errno_ret(ENOTTY)
}

/// # Safety
/// `_termios_p` is not dereferenced; returns `-1` (`ENOTTY`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn tcsetattr(_fd: i32, _optional_actions: i32, _termios_p: *const u8) -> i32 {
    set_errno_ret(ENOTTY)
}

pub mod elf_loader;
#[cfg(test)]
mod elf_loader_tests;
pub use elf_loader::*;
pub mod process_syscall;
pub use process_syscall::*;

#[cfg(test)]
mod rlimit_tests {
    use super::*;

    struct Ring3TestResetGuard;
    impl Drop for Ring3TestResetGuard {
        fn drop(&mut self) {
            set_ring3_syscall_context_for_test(false, 0, 0, false);
        }
    }

    #[test]
    fn test_getrlimit_virtual_memory_infinity_and_stack_bounds() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let mut rlim = [0u64; 2];
            assert_eq!(getrlimit(RLIMIT_AS, &mut rlim), 0);
            assert_eq!(rlim, [RLIM_INFINITY, RLIM_INFINITY]);
            assert!(rlim[0] >= (1u64 << 38));

            rlim = [0; 2];
            assert_eq!(getrlimit(RLIMIT_DATA, &mut rlim), 0);
            assert_eq!(rlim, [RLIM_INFINITY, RLIM_INFINITY]);

            rlim = [0; 2];
            assert_eq!(getrlimit(RLIMIT_RSS, &mut rlim), 0);
            assert_eq!(rlim, [RLIM_INFINITY, RLIM_INFINITY]);

            assert_eq!(getrlimit(RLIMIT_STACK, &mut rlim), 0);
            assert_eq!(rlim, [16 * 1024 * 1024, 16 * 1024 * 1024]);

            assert_eq!(getrlimit(RLIMIT_CORE, &mut rlim), 0);
            assert_eq!(rlim, [0, 0]);

            assert_eq!(getrlimit(RLIMIT_NOFILE, &mut rlim), 0);
            assert_eq!(rlim, [1024, 1024]);

            rlim = [0; 2];
            assert_eq!(getrlimit64(RLIMIT_AS, &mut rlim), 0);
            assert_eq!(rlim, [RLIM_INFINITY, RLIM_INFINITY]);
        }
    }

    #[test]
    fn test_r6_ring3_access_ok_enforces_pte_user_and_blocks_supervisor_ranges() {
        let _guard = crate::test_mocks::lock_test();
        let _reset = Ring3TestResetGuard;
        unsafe {
            let user_buf = [0u8; 64];
            let u_start = user_buf.as_ptr() as u64;
            let u_end = u_start + user_buf.len() as u64;
            let kernel_static_addr = (&raw const CHILD_PROC_TABLE) as u64;

            // Ring-0 Servo mode (`is_ring3 == false`) permits kernel static/heap buffers seamlessly.
            assert!(!is_ring3_context_active());
            assert!(check_access_ok_for_mode(
                kernel_static_addr,
                32,
                false,
                false
            ));
            {
                let _guard_r3 = Ring3ContextGuard::enter_with_slot_and_pid(0x00C0_1000, 0, 100);
                assert!(is_ring3_context_active());
                assert_eq!(RING3_ACTIVE_PML4.load(Ordering::Acquire), 0x00C0_1000);
            }
            assert!(!is_ring3_context_active());

            // Ring-3 mode with read-only PTE_USER_RO window rejects kernel .data (PTE_USER=0),
            // low < 4 MiB addresses, KERNEL_TABLE_WINDOW, and writable syscalls on RO pages!
            set_ring3_syscall_context_for_test(true, u_start, u_end, false);
            assert!(is_ring3_context_active());
            assert!(!check_access_ok_for_mode(0x0010_0000, 16, false, true));
            assert!(!check_access_ok_for_mode(
                libhr_common::kernel_layout::MEM_PROC_TABLE as u64,
                16,
                false,
                true
            ));
            assert!(!access_ok_read(kernel_static_addr, 16));
            *crate::__errno_location() = 0;
            assert_eq!(syscall(1, 1, kernel_static_addr as usize, 16, 0, 0, 0), -1);
            assert_eq!(*crate::__errno_location(), EFAULT);

            // Read-only user buffer succeeds on SYS_write (read) but fails with EFAULT on SYS_getrandom (write)
            assert_eq!(syscall(1, 1, u_start as usize, 8, 0, 0, 0), 8);
            *crate::__errno_location() = 0;
            assert_eq!(syscall(318, u_start as usize, 16, 0, 0, 0, 0), -1);
            assert_eq!(*crate::__errno_location(), EFAULT);

            // Upgrading simulated PTE to PTE_USER_RW allows SYS_getrandom and ARCH_SET_FS/ARCH_GET_FS
            set_ring3_syscall_context_for_test(true, u_start, u_end, true);
            assert_eq!(syscall(318, u_start as usize, 16, 0, 0, 0, 0), 16);

            // Ring-3 ARCH_SET_FS rejects upper-half canonical kernel VA with EINVAL
            *crate::__errno_location() = 0;
            assert_eq!(
                syscall(158, 4098, 0xFFFF_8000_0000_1000usize, 0, 0, 0, 0),
                -1
            );
            assert_eq!(*crate::__errno_location(), EINVAL);
        }
    }
}
