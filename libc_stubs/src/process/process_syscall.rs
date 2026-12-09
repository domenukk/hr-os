//! Linux `x86_64` `syscall` multiplexor, `epoll` table, `ARCH_SET_FS` canonical validation,
//! zlib `uncompress`, and miscellaneous POSIX user/scheduler/timezone C-ABI shims.

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(feature = "servo_user"))]
use crate::process::active_ring3_slot;
use crate::{
    errno_impl::*,
    process::{
        access_ok_read, access_ok_string, access_ok_write, current_process_pid, execve, fork,
        is_ring3_context_active, wait4, SmapUserAccessGuard,
    },
};

const ARCH_SET_GS: i32 = 4097;
const ARCH_SET_FS: i32 = 4098;
const ARCH_GET_FS: i32 = 4099;
const ARCH_GET_GS: i32 = 4100;
const ARCH_GET_CPUID: i32 = 4101;

#[cfg(not(target_arch = "aarch64"))]
mod sys_nr {
    pub const SYS_READ: i64 = 0;
    pub const SYS_WRITE: i64 = 1;
    pub const SYS_OPEN: i64 = 2;
    pub const SYS_CLOSE: i64 = 3;
    pub const SYS_STAT: i64 = 4;
    pub const SYS_FSTAT: i64 = 5;
    pub const SYS_LSTAT: i64 = 6;
    pub const SYS_LSEEK: i64 = 8;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MMAP: i64 = 9;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MPROTECT: i64 = 10;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MUNMAP: i64 = 11;
    pub const SYS_IOCTL: i64 = 16;
    pub const SYS_ACCESS: i64 = 21;
    pub const SYS_SCHED_YIELD: i64 = 24;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MADVISE: i64 = 28;
    pub const SYS_GETPID: i64 = 39;
    pub const SYS_SOCKET: i64 = 41;
    pub const SYS_CONNECT: i64 = 42;
    pub const SYS_ACCEPT: i64 = 43;
    pub const SYS_SENDTO: i64 = 44;
    pub const SYS_RECVFROM: i64 = 45;
    pub const SYS_SENDMSG: i64 = 46;
    pub const SYS_RECVMSG: i64 = 47;
    pub const SYS_SHUTDOWN: i64 = 48;
    pub const SYS_BIND: i64 = 49;
    pub const SYS_LISTEN: i64 = 50;
    pub const SYS_FORK: i64 = 57;
    pub const SYS_EXECVE: i64 = 59;
    pub const SYS_EXIT: i64 = 60;
    pub const SYS_WAIT4: i64 = 61;
    pub const SYS_FCNTL: i64 = 72;
    pub const SYS_MKDIR: i64 = 83;
    pub const SYS_RMDIR: i64 = 84;
    pub const SYS_UNLINK: i64 = 87;
    pub const SYS_ARCH_PRCTL: i64 = 158;
    pub const SYS_GETTID: i64 = 186;
    pub const SYS_TIME: i64 = 201;
    pub const SYS_FUTEX: i64 = 202;
    pub const SYS_CLOCK_GETTIME: i64 = 228;
    pub const SYS_EXIT_GROUP: i64 = 231;
    pub const SYS_EPOLL_WAIT: i64 = 232;
    pub const SYS_EPOLL_CTL: i64 = 233;
    pub const SYS_OPENAT: i64 = 257;
    pub const SYS_MKDIRAT: i64 = 258;
    pub const SYS_NEWFSTATAT: i64 = 262;
    pub const SYS_UNLINKAT: i64 = 263;
    pub const SYS_FACCESSAT: i64 = 269;
    pub const SYS_EPOLL_PWAIT: i64 = 281;
    pub const SYS_ACCEPT4: i64 = 288;
    pub const SYS_EVENTFD2: i64 = 290;
    pub const SYS_EPOLL_CREATE1: i64 = 291;
    pub const SYS_PIPE2: i64 = 293;
    pub const SYS_GETRANDOM: i64 = 318;
    pub const SYS_STATX: i64 = 332;
}

#[cfg(target_arch = "aarch64")]
mod sys_nr {
    pub const SYS_EVENTFD2: i64 = 19;
    pub const SYS_EPOLL_CREATE1: i64 = 20;
    pub const SYS_EPOLL_CTL: i64 = 21;
    pub const SYS_EPOLL_PWAIT: i64 = 22;
    pub const SYS_FCNTL: i64 = 25;
    pub const SYS_IOCTL: i64 = 29;
    pub const SYS_MKDIRAT: i64 = 34;
    pub const SYS_UNLINKAT: i64 = 35;
    pub const SYS_FACCESSAT: i64 = 48;
    pub const SYS_OPENAT: i64 = 56;
    pub const SYS_CLOSE: i64 = 57;
    pub const SYS_PIPE2: i64 = 59;
    pub const SYS_LSEEK: i64 = 62;
    pub const SYS_READ: i64 = 63;
    pub const SYS_WRITE: i64 = 64;
    pub const SYS_NEWFSTATAT: i64 = 79;
    pub const SYS_FSTAT: i64 = 80;
    pub const SYS_EXIT: i64 = 93;
    pub const SYS_EXIT_GROUP: i64 = 94;
    pub const SYS_FUTEX: i64 = 98;
    pub const SYS_CLOCK_GETTIME: i64 = 113;
    pub const SYS_SCHED_YIELD: i64 = 124;
    pub const SYS_GETPID: i64 = 172;
    pub const SYS_GETTID: i64 = 178;
    pub const SYS_SOCKET: i64 = 198;
    pub const SYS_BIND: i64 = 200;
    pub const SYS_LISTEN: i64 = 201;
    pub const SYS_ACCEPT: i64 = 202;
    pub const SYS_CONNECT: i64 = 203;
    pub const SYS_SENDTO: i64 = 206;
    pub const SYS_RECVFROM: i64 = 207;
    pub const SYS_SHUTDOWN: i64 = 210;
    pub const SYS_SENDMSG: i64 = 211;
    pub const SYS_RECVMSG: i64 = 212;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MUNMAP: i64 = 215;
    pub const SYS_FORK: i64 = 220;
    pub const SYS_EXECVE: i64 = 221;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MMAP: i64 = 222;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MPROTECT: i64 = 226;
    #[cfg(not(feature = "servo_user"))]
    pub const SYS_MADVISE: i64 = 233;
    pub const SYS_ACCEPT4: i64 = 242;
    pub const SYS_WAIT4: i64 = 260;
    pub const SYS_GETRANDOM: i64 = 278;
    pub const SYS_STATX: i64 = 291;
    // Unused legacy non-at numbers kept distinct negative sentinels on AArch64:
    pub const SYS_OPEN: i64 = -1002;
    pub const SYS_STAT: i64 = -1004;
    pub const SYS_LSTAT: i64 = -1006;
    pub const SYS_ACCESS: i64 = -1021;
    pub const SYS_MKDIR: i64 = -1083;
    pub const SYS_RMDIR: i64 = -1084;
    pub const SYS_UNLINK: i64 = -1087;
    pub const SYS_ARCH_PRCTL: i64 = -1158;
    pub const SYS_TIME: i64 = -1201;
    pub const SYS_EPOLL_WAIT: i64 = -1232;
}

use sys_nr::*;

const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
#[cfg(not(target_arch = "aarch64"))]
const EPOLL_EVENT_SIZE: usize = 12;
#[cfg(not(target_arch = "aarch64"))]
const EPOLL_DATA_OFFSET: usize = 4;
#[cfg(not(target_arch = "aarch64"))]
const STAT_STRUCT_BYTES: u64 = 144;
#[cfg(target_arch = "aarch64")]
const EPOLL_EVENT_SIZE: usize = 16;
#[cfg(target_arch = "aarch64")]
const EPOLL_DATA_OFFSET: usize = 8;
#[cfg(target_arch = "aarch64")]
const STAT_STRUCT_BYTES: u64 = 128;

/// Returns `true` when `addr` is a valid canonical `FS.base` value for the active privilege mode.
///
/// In Ring-3 (`is_ring3 == true`), `addr` must lie in the 47-bit lower canonical half
/// (`(addr >> 47) == 0`). In Ring-0, `addr` must be a valid 48-bit sign-extended canonical address
/// so `wrmsr(IA32_FS_BASE)` can never fault with `#GP(0)`.
#[inline]
pub const fn is_canonical_fs_base(addr: u64, is_ring3: bool) -> bool {
    if is_ring3 {
        (addr >> 47) == 0
    } else {
        let sign = (addr as i64) >> 47;
        sign == 0 || sign == -1
    }
}

#[derive(Copy, Clone)]
struct SyscallEpollEntry {
    owner_pid: i32,
    epfd: i32,
    fd: i32,
    wanted_events: u32,
    event_data: u64,
}

static EPOLL_TABLE_LOCK: AtomicBool = AtomicBool::new(false);
static mut EPOLL_ENTRIES: alloc::vec::Vec<SyscallEpollEntry> = alloc::vec::Vec::new();

struct EpollTableLockGuard;

impl EpollTableLockGuard {
    #[inline]
    fn acquire() -> Self {
        while let Err(_held) = EPOLL_TABLE_LOCK.compare_exchange_weak(
            false,
            true,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for EpollTableLockGuard {
    #[inline]
    fn drop(&mut self) {
        EPOLL_TABLE_LOCK.store(false, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn reset_syscall_epoll_entries_for_test() {
    let drained = {
        let _lock = EpollTableLockGuard::acquire();
        unsafe { core::mem::take(crate::static_mut(&raw mut EPOLL_ENTRIES)) }
    };
    drop(drained);
}

unsafe fn epoll_fd_ready_events(fd: i32) -> u32 {
    let vnet_end = crate::net::VNET_BASE + crate::net::MAX_VNET as i32;
    if (100..=115).contains(&fd) {
        (crate::net::kernel_has_data(fd) as u32)
            | ((crate::net::kernel_is_connected(fd) as u32) << 2)
    } else if (116..=199).contains(&fd) {
        4 | (crate::file_io::waker_is_readable(fd) as u32)
    } else if (10000..=11023).contains(&fd) {
        crate::net::has_data(fd) as u32
    } else if (crate::net::VNET_BASE..vnet_end).contains(&fd) {
        (crate::net::has_data(fd) as u32) | ((crate::net::vnet_is_connected(fd) as u32) << 2)
    } else {
        0
    }
}

unsafe fn sys_futex_helper(
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
    arg6: usize,
) -> i64 {
    crate::pthread::futex_syscall(
        arg1 as u64,
        arg2 as u32,
        arg3 as u32,
        arg4 as u64,
        arg5 as u64,
        arg6 as u32,
    )
}

pub(crate) unsafe fn prune_syscall_epoll_entries_for_fd(owner_pid: i32, closed_fd: i32) {
    let _lock = EpollTableLockGuard::acquire();
    let entries = crate::static_mut(&raw mut EPOLL_ENTRIES);
    entries.retain(|e| !(e.owner_pid == owner_pid && (e.epfd == closed_fd || e.fd == closed_fd)));
}

unsafe fn sys_epoll_ctl(epfd: i32, op: i32, fd: i32, arg4: usize) -> i64 {
    let caller_pid = current_process_pid();
    let event_ptr = arg4 as *const u8;
    if op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD {
        if arg4 != 0 && !access_ok_read(arg4 as u64, EPOLL_EVENT_SIZE as u64) {
            return set_errno_ret(EFAULT) as i64;
        }
        let (wanted, data) = if !event_ptr.is_null() {
            let _smap = SmapUserAccessGuard::enter();
            (
                core::ptr::read_unaligned(event_ptr as *const u32),
                core::ptr::read_unaligned(event_ptr.add(EPOLL_DATA_OFFSET) as *const u64),
            )
        } else {
            (1 | 4, fd as u64)
        };
        let new_entry = SyscallEpollEntry {
            owner_pid: caller_pid,
            epfd,
            fd,
            wanted_events: wanted,
            event_data: data,
        };
        let added_count = {
            let _lock = EpollTableLockGuard::acquire();
            let entries = crate::static_mut(&raw mut EPOLL_ENTRIES);
            for entry in entries.iter_mut() {
                if entry.owner_pid == caller_pid && entry.epfd == epfd && entry.fd == fd {
                    *entry = new_entry;
                    return 0;
                }
            }
            if let Err(_oom) = entries.try_reserve(1) {
                return set_errno_ret(ENOMEM) as i64;
            }
            entries.push(new_entry);
            entries.len()
        };
        if crate::is_serial_verbose() {
            let mut b = [0u8; 10];
            crate::serial_write(b"[EPOLL] ADD fd=");
            crate::serial_write(crate::format_u32(fd as u32, &mut b));
            crate::serial_write(b" n=");
            crate::serial_write(crate::format_u32(added_count as u32, &mut b));
            crate::serial_write(b"\r\n");
        }
        0
    } else if op == EPOLL_CTL_DEL {
        let _lock = EpollTableLockGuard::acquire();
        let entries = crate::static_mut(&raw mut EPOLL_ENTRIES);
        if let Some(pos) = entries
            .iter()
            .position(|e| e.owner_pid == caller_pid && e.epfd == epfd && e.fd == fd)
        {
            entries.swap_remove(pos);
            0
        } else {
            set_errno_ret(ENOENT) as i64
        }
    } else {
        set_errno_ret(EINVAL) as i64
    }
}

unsafe fn sys_epoll_wait(epfd: i32, arg2: usize, max_events: usize, timeout: i32) -> i64 {
    if max_events > 0
        && !access_ok_write(
            arg2 as u64,
            (max_events as u64).saturating_mul(EPOLL_EVENT_SIZE as u64),
        )
    {
        return set_errno_ret(EFAULT) as i64;
    }
    let caller_pid = current_process_pid();
    let events_buf = arg2 as *mut u8;
    if !events_buf.is_null() && max_events > 0 {
        let mut snapshot = alloc::vec::Vec::new();
        {
            let _lock = EpollTableLockGuard::acquire();
            let entries = crate::static_ref(&raw const EPOLL_ENTRIES);
            for &entry in entries.iter() {
                if entry.owner_pid == caller_pid && entry.epfd == epfd {
                    if let Err(_oom) = snapshot.try_reserve(1) {
                        return set_errno_ret(ENOMEM) as i64;
                    }
                    snapshot.push(entry);
                }
            }
        }
        let mut ready_out = alloc::vec::Vec::new();
        for entry in &snapshot {
            if ready_out.len() >= max_events {
                break;
            }
            let events = epoll_fd_ready_events(entry.fd) & entry.wanted_events;
            if events != 0 {
                if let Err(_oom) = ready_out.try_reserve(1) {
                    return set_errno_ret(ENOMEM) as i64;
                }
                ready_out.push((events, entry.event_data));
            }
        }
        if !ready_out.is_empty() {
            let _smap = SmapUserAccessGuard::enter();
            for (idx, &(events, token_data)) in ready_out.iter().enumerate() {
                let ep = events_buf.add(idx * EPOLL_EVENT_SIZE);
                core::ptr::write_unaligned(ep as *mut u32, events);
                core::ptr::write_unaligned(ep.add(EPOLL_DATA_OFFSET) as *mut u64, token_data);
            }
            return ready_out.len() as i64;
        }
    }
    if timeout != 0 {
        crate::pthread::sleep_yield();
    }
    0
}

#[inline]
unsafe fn read_user_only_fs_base() -> u64 {
    #[cfg(not(feature = "servo_user"))]
    {
        extern "C" {
            fn hr_get_user_fs_base() -> u64;
        }
        hr_get_user_fs_base()
    }
    #[cfg(feature = "servo_user")]
    {
        crate::pthread::get_fs_base_pub()
    }
}

#[inline]
unsafe fn write_user_only_fs_base(addr: u64) -> i64 {
    #[cfg(not(feature = "servo_user"))]
    {
        extern "C" {
            fn hr_set_user_fs_base(addr: u64) -> i64;
        }
        let rc = hr_set_user_fs_base(addr);
        if rc < 0 {
            set_errno_ret(EINVAL) as i64
        } else {
            0
        }
    }
    #[cfg(feature = "servo_user")]
    {
        crate::pthread::set_fs_base_pub(addr);
        0
    }
}

unsafe fn sys_exit_helper(raw_status: usize) -> i64 {
    let exit_code = ((raw_status as i32) & 0xff) as i64;
    if is_ring3_context_active() {
        #[cfg(not(feature = "servo_user"))]
        {
            let slot = active_ring3_slot();
            if slot > 0 {
                extern "C" {
                    fn hr_thread_return_slot(slot: i64, exit_code: i64);
                }
                hr_thread_return_slot(slot, exit_code);
                #[cfg(test)]
                return 0;
            }
        }
    }
    #[cfg(test)]
    {
        let _unused_exit_code = exit_code;
        0
    }
    #[cfg(not(test))]
    {
        crate::process::_exit(exit_code as i32);
    }
}

unsafe fn sys_arch_prctl_helper(code: i32, addr: u64) -> i64 {
    let is_ring3 = is_ring3_context_active();
    match code {
        ARCH_SET_FS => {
            if !is_canonical_fs_base(addr, is_ring3) {
                return set_errno_ret(EINVAL) as i64;
            }
            if addr != 0 && (addr >> 47) == 0 && !access_ok_read(addr, 8) {
                return set_errno_ret(EFAULT) as i64;
            }
            if is_ring3 {
                write_user_only_fs_base(addr)
            } else {
                crate::pthread::set_fs_base_pub(addr);
                0
            }
        }
        ARCH_GET_FS => {
            if !access_ok_write(addr, 8) {
                return set_errno_ret(EFAULT) as i64;
            }
            // Never expose kernel `IA32_FS_BASE` to Ring-3 callers.
            let fs_val = if is_ring3 {
                read_user_only_fs_base()
            } else {
                crate::pthread::get_fs_base_pub()
            };
            let _smap = SmapUserAccessGuard::enter();
            *(addr as *mut u64) = fs_val;
            0
        }
        ARCH_SET_GS => {
            if !is_canonical_fs_base(addr, is_ring3) {
                return set_errno_ret(EINVAL) as i64;
            }
            if !access_ok_read(addr, 8) {
                return set_errno_ret(EFAULT) as i64;
            }
            0
        }
        ARCH_GET_GS | ARCH_GET_CPUID => {
            if !access_ok_write(addr, 8) {
                return set_errno_ret(EFAULT) as i64;
            }
            let _smap = SmapUserAccessGuard::enter();
            *(addr as *mut u64) = 0;
            0
        }
        _ => set_errno_ret(EINVAL) as i64,
    }
}

unsafe fn syscall_fs_and_epoll(
    number: i64,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> Option<i64> {
    let fd1 = arg1 as i32;
    match number {
        SYS_STATX => {
            const AT_EMPTY_PATH: i32 = 0x1000;
            const STATX_BYTES: usize = 256;
            const STATX_BASIC_STATS: u32 = 0x7ff;
            const STATX_OFF_BLKSIZE: usize = 4;
            const STATX_OFF_NLINK: usize = 16;
            const STATX_OFF_MODE: usize = 28;
            const STATX_OFF_SIZE: usize = 40;
            const STATX_OFF_BLOCKS: usize = 48;
            #[cfg(target_arch = "aarch64")]
            const ST_OFF_MODE: usize = 16;
            #[cfg(not(target_arch = "aarch64"))]
            const ST_OFF_MODE: usize = 24;
            const ST_OFF_SIZE: usize = 48;
            const ST_OFF_BLOCKS: usize = 64;

            if !access_ok_write(arg5 as u64, STATX_BYTES as u64) {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            let path_ptr = arg2 as *const u8;
            let flags = arg3 as i32;
            let mut st_buf = [0u8; 144];
            let rc = if (flags & AT_EMPTY_PATH) != 0 {
                crate::file_io::fstat(fd1, st_buf.as_mut_ptr())
            } else {
                let Some(path_len) = access_ok_string(path_ptr, 256) else {
                    return Some(set_errno_ret(EFAULT) as i64);
                };
                if path_len == 0 {
                    crate::file_io::fstat(fd1, st_buf.as_mut_ptr())
                } else {
                    crate::file_io::stat(path_ptr, st_buf.as_mut_ptr())
                }
            };
            if rc != 0 {
                return Some(rc as i64);
            }
            let mode = core::ptr::read_unaligned(st_buf.as_ptr().add(ST_OFF_MODE) as *const u32);
            let size = core::ptr::read_unaligned(st_buf.as_ptr().add(ST_OFF_SIZE) as *const i64)
                .max(0) as u64;
            let blocks = core::ptr::read_unaligned(st_buf.as_ptr().add(ST_OFF_BLOCKS) as *const i64)
                .max(0) as u64;
            let is_dir = (mode & 0o170000) == 0o040000;
            let _smap = SmapUserAccessGuard::enter();
            let statxbuf = arg5 as *mut u8;
            core::ptr::write_bytes(statxbuf, 0, STATX_BYTES);
            core::ptr::write_unaligned(statxbuf as *mut u32, STATX_BASIC_STATS);
            core::ptr::write_unaligned(statxbuf.add(STATX_OFF_BLKSIZE) as *mut u32, 4096);
            core::ptr::write_unaligned(
                statxbuf.add(STATX_OFF_NLINK) as *mut u32,
                if is_dir { 2 } else { 1 },
            );
            core::ptr::write_unaligned(statxbuf.add(STATX_OFF_MODE) as *mut u16, mode as u16);
            core::ptr::write_unaligned(statxbuf.add(STATX_OFF_SIZE) as *mut u64, size);
            core::ptr::write_unaligned(statxbuf.add(STATX_OFF_BLOCKS) as *mut u64, blocks);
            Some(0)
        }
        SYS_STAT | SYS_FSTAT | SYS_LSTAT | SYS_NEWFSTATAT => {
            let buf_addr = if number == SYS_NEWFSTATAT { arg3 } else { arg2 } as u64;
            if !access_ok_write(buf_addr, STAT_STRUCT_BYTES) {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            if number == SYS_FSTAT || (number == SYS_NEWFSTATAT && (arg4 as i32 & 0x1000) != 0) {
                return Some(crate::file_io::fstat(fd1, buf_addr as *mut u8) as i64);
            }
            let path_ptr = (if number == SYS_NEWFSTATAT { arg2 } else { arg1 }) as *const u8;
            if access_ok_string(path_ptr, 256).is_none() {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            Some(crate::file_io::stat(path_ptr, buf_addr as *mut u8) as i64)
        }
        SYS_LSEEK => Some(crate::file_io::lseek(fd1, arg2 as i64, arg3 as i32)),
        SYS_IOCTL => Some(set_errno_ret(ENOSYS) as i64),
        SYS_ACCESS => Some(crate::file_io::access(arg1 as *const u8, arg2 as i32) as i64),
        SYS_MKDIR => Some(crate::file_io::mkdir(arg1 as *const u8, arg2 as u32) as i64),
        SYS_RMDIR => Some(crate::file_io::rmdir(arg1 as *const u8) as i64),
        SYS_UNLINK => Some(crate::file_io::unlink(arg1 as *const u8) as i64),
        SYS_MKDIRAT => Some(crate::file_io::mkdirat(fd1, arg2 as *const u8, arg3 as u32) as i64),
        SYS_UNLINKAT => Some(crate::file_io::unlinkat(fd1, arg2 as *const u8, arg3 as i32) as i64),
        SYS_FACCESSAT => {
            Some(crate::file_io::faccessat(fd1, arg2 as *const u8, arg3 as i32, arg4 as i32) as i64)
        }
        SYS_FCNTL => {
            let (cmd, arg) = (arg2 as i32, arg3 as i32);
            if cmd == 4 && (100..=115).contains(&fd1) {
                crate::net::set_kernel_socket_nonblocking(fd1, (arg & 0x800) != 0);
            } else if cmd == 3 && (100..=115).contains(&fd1) {
                return Some(if crate::net::is_kernel_socket_nonblocking(fd1) {
                    0x800
                } else {
                    0
                });
            }
            Some(0)
        }
        SYS_OPEN | SYS_OPENAT => {
            let (p, flags) = if number == SYS_OPENAT {
                (arg2 as *const u8, arg3 as i32)
            } else {
                (arg1 as *const u8, arg2 as i32)
            };
            if access_ok_string(p, 256).is_none() {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            Some(crate::file_io::open_with_flags(p, flags) as i64)
        }
        SYS_CLOSE => Some(crate::file_io::close(fd1) as i64),
        SYS_EPOLL_CREATE1 => Some(crate::file_io::next_dummy_fd() as i64),
        SYS_EVENTFD2 => {
            let fd = crate::file_io::next_dummy_fd();
            if fd < 0 {
                return Some(-1);
            }
            crate::file_io::waker_init(fd, arg1 as u64);
            Some(fd as i64)
        }
        SYS_EPOLL_CTL => Some(sys_epoll_ctl(fd1, arg2 as i32, arg3 as i32, arg4)),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => Some(sys_epoll_wait(fd1, arg2, arg3, arg4 as i32)),
        SYS_PIPE2 => {
            if !access_ok_write(arg1 as u64, 8) {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            let pipefd = arg1 as *mut i32;
            let rfd = crate::file_io::next_dummy_fd();
            if rfd < 0 {
                return Some(-1);
            }
            let wfd = crate::file_io::next_dummy_fd();
            if wfd < 0 {
                crate::file_io::release_dummy_fd(rfd);
                return Some(-1);
            }
            crate::file_io::waker_bind_pipe(rfd, wfd);
            {
                let _smap = SmapUserAccessGuard::enter();
                *pipefd = rfd;
                *pipefd.add(1) = wfd;
            }
            Some(0)
        }
        SYS_ARCH_PRCTL => Some(sys_arch_prctl_helper(fd1, arg2 as u64)),
        _ => None,
    }
}

unsafe fn sys_getrandom_helper(buf_addr: usize, len: usize) -> i64 {
    *crate::__errno_location() = 0;
    if len > 0 {
        if !access_ok_write(buf_addr as u64, len as u64) {
            return set_errno_ret(EFAULT) as i64;
        }
        crate::file_io::fill_prng_bytes(buf_addr as *mut u8, len);
    }
    len as i64
}

#[cfg(not(feature = "servo_user"))]
unsafe fn sys_vma_ops_helper(
    number: i64,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
    arg6: usize,
) -> Option<i64> {
    match number {
        SYS_MMAP => {
            let ptr = crate::memory::mmap(
                arg1 as *mut u8,
                arg2,
                arg3 as i32,
                arg4 as i32,
                arg5 as i32,
                arg6 as i64,
            );
            if ptr == crate::memory::MAP_FAILED {
                Some(-1)
            } else {
                Some(ptr as usize as i64)
            }
        }
        SYS_MPROTECT => {
            if is_ring3_context_active()
                && !crate::memory::is_vma_reserve_addr(arg1)
                && !access_ok_read(arg1 as u64, arg2 as u64)
            {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            Some(crate::memory::mprotect(arg1 as *mut u8, arg2, arg3 as i32) as i64)
        }
        SYS_MUNMAP => {
            if is_ring3_context_active()
                && !crate::memory::is_vma_reserve_addr(arg1)
                && !access_ok_read(arg1 as u64, arg2 as u64)
            {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            Some(crate::memory::munmap(arg1 as *mut u8, arg2) as i64)
        }
        SYS_MADVISE => {
            if is_ring3_context_active()
                && !crate::memory::is_vma_reserve_addr(arg1)
                && !access_ok_read(arg1 as u64, arg2 as u64)
            {
                return Some(set_errno_ret(EFAULT) as i64);
            }
            Some(crate::memory::madvise(arg1 as *mut u8, arg2, arg3 as i32) as i64)
        }
        _ => None,
    }
}

/// Dispatches Linux `x86_64` `syscall(number, arg1..arg6)` numbers to bare-metal subsystems.
///
/// # Safety
/// User-provided pointer arguments are validated via `access_ok_*`; callers must pass register-sized values.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn syscall(
    number: i64,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
    arg6: usize,
) -> i64 {
    let (fd1, a2_u8, a2_mut) = (arg1 as i32, arg2 as *const u8, arg2 as *mut u8);
    match number {
        SYS_READ => return crate::file_io::read(fd1, a2_mut, arg3) as i64,
        SYS_WRITE => return crate::file_io::write(fd1, a2_u8, arg3) as i64,
        SYS_SOCKET => return crate::net::socket(fd1, arg2 as i32, arg3 as i32) as i64,
        SYS_CONNECT => return crate::net::connect(fd1, a2_u8, arg3 as u32) as i64,
        SYS_ACCEPT => return crate::net::accept4(fd1, a2_mut, arg3 as *mut u32, 0) as i64,
        SYS_ACCEPT4 => {
            return crate::net::accept4(fd1, a2_mut, arg3 as *mut u32, arg4 as i32) as i64
        }
        SYS_SENDTO => {
            return crate::net::sendto(
                fd1,
                a2_u8,
                arg3,
                arg4 as i32,
                arg5 as *const u8,
                arg6 as u32,
            ) as i64
        }
        SYS_RECVFROM => {
            return crate::net::recvfrom(
                fd1,
                a2_mut,
                arg3,
                arg4 as i32,
                arg5 as *mut u8,
                arg6 as *mut u32,
            ) as i64
        }
        SYS_SENDMSG => return crate::net::sendmsg(fd1, a2_u8, arg3 as i32) as i64,
        SYS_RECVMSG => return crate::net::recvmsg(fd1, a2_mut, arg3 as i32) as i64,
        SYS_SHUTDOWN => return crate::net::shutdown(fd1, arg2 as i32) as i64,
        SYS_BIND => return crate::net::bind(fd1, a2_u8, arg3 as u32) as i64,
        SYS_LISTEN => return crate::net::listen(fd1, arg2 as i32) as i64,
        SYS_FORK => return fork() as i64,
        SYS_EXECVE => {
            return execve(
                arg1 as *const u8,
                arg2 as *const *const u8,
                arg3 as *const *const u8,
            ) as i64
        }
        SYS_EXIT | SYS_EXIT_GROUP => return sys_exit_helper(arg1),
        SYS_WAIT4 => return wait4(fd1, arg2 as *mut i32, arg3 as i32, arg4 as *mut u8) as i64,
        SYS_GETRANDOM => return sys_getrandom_helper(arg1, arg2),
        SYS_GETTID => return crate::pthread::current_linux_tid(),
        SYS_GETPID => return current_process_pid() as i64,
        SYS_TIME => {
            let tloc = arg1 as *mut i64;
            if !tloc.is_null() && !access_ok_write(arg1 as u64, 8) {
                return set_errno_ret(EFAULT) as i64;
            }
            let secs = crate::time::time(core::ptr::null_mut());
            if !tloc.is_null() {
                let _smap = SmapUserAccessGuard::enter();
                core::ptr::write_unaligned(tloc, secs);
            }
            return secs;
        }
        SYS_SCHED_YIELD => {
            if crate::is_serial_verbose() {
                static mut YIELD_COUNT: u32 = 0;
                if YIELD_COUNT < 50 {
                    YIELD_COUNT += 1;
                    let mut buf = [0u8; 10];
                    crate::serial_write(b"[yield slot=");
                    let slot = crate::pthread::CURRENT_SLOT as u32;
                    crate::serial_write(crate::format_u32(slot, &mut buf));
                    crate::serial_write(b"]\r\n");
                }
            }
            let rc = crate::pthread::sched_yield();
            debug_assert_eq!(rc, 0);
            return 0;
        }
        SYS_CLOCK_GETTIME => {
            let ts_sz = core::mem::size_of::<crate::time::Timespec>() as u64;
            if !access_ok_write(arg2 as u64, ts_sz) {
                return set_errno_ret(EFAULT) as i64;
            }
            let mut local_ts = crate::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let rc = crate::time::clock_gettime(fd1, &mut local_ts);
            if rc == 0 {
                let _smap = SmapUserAccessGuard::enter();
                core::ptr::write_unaligned(arg2 as *mut crate::time::Timespec, local_ts);
            }
            return rc as i64;
        }
        SYS_FUTEX => return sys_futex_helper(arg1, arg2, arg3, arg4, arg5, arg6),
        _ => {}
    }
    #[cfg(not(feature = "servo_user"))]
    if let Some(rc) = sys_vma_ops_helper(number, arg1, arg2, arg3, arg4, arg5, arg6) {
        return rc;
    }
    if let Some(rc) = syscall_fs_and_epoll(number, arg1, arg2, arg3, arg4, arg5) {
        return rc;
    }
    crate::serial_write(b"[libc_stubs] syscall(");
    let mut buf = [0u8; 10];
    crate::serial_write(crate::format_u32(number as u32, &mut buf));
    crate::serial_write(b") -> ENOSYS\r\n");
    set_errno_ret(ENOSYS) as i64
}

/// # Safety
/// `_attr` may be null or a `posix_spawnattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnattr_destroy(_attr: *mut u8) -> i32 {
    0
}

/// # Safety
/// `_attr` may be null or a `posix_spawnattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnattr_setpgroup(_attr: *mut u8, _pgroup: i32) -> i32 {
    0
}

/// # Safety
/// `_attr` and `_sigdefault` may be null or valid spawn attribute pointers.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawnattr_setsigdefault(
    _attr: *mut u8,
    _sigdefault: *const u8,
) -> i32 {
    0
}

/// # Safety
/// `_file_actions` may be null or a `posix_spawn_file_actions_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_spawn_file_actions_destroy(_file_actions: *mut u8) -> i32 {
    0
}

/// # Safety
/// Callback pointers may be null; fork handlers are no-ops on bare metal.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_atfork(
    _prepare: *const u8,
    _parent: *const u8,
    _child: *const u8,
) -> i32 {
    0
}

static mut RAND_SEED: u64 = 12345;

/// # Safety
/// Non-cryptographic C `rand()` LCG; single-address state update.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn rand() -> i32 {
    RAND_SEED = RAND_SEED.wrapping_mul(6364136223846793005).wrapping_add(1);
    ((RAND_SEED >> 33) & 0x7FFFFFFF) as i32
}

/// # Safety
/// Seeds the non-cryptographic C `rand()` LCG.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn srand(seed: u32) {
    RAND_SEED = seed as u64;
}

/// # Safety
/// Safe to invoke from any C caller; returns logical CPU 0.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sched_getcpu() -> i32 {
    0
}

/// # Safety
/// `_setp` is not dereferenced; returns CPU count 1.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __sched_cpucount(_setsize: usize, _setp: *const u8) -> i32 {
    1
}

/// # Safety
/// Safe C-ABI stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setuid(_uid: u32) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setgid(_gid: u32) -> i32 {
    0
}

/// # Safety
/// `_list` is not dereferenced; returns `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setgroups(_size: usize, _list: *const u32) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI stub returning `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn killpg(_pgrp: i32, _sig: i32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// `_pathname` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lchown(_pathname: *const u8, _owner: u32, _group: u32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Safe C-ABI stub returning null (no group database).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getgrgid(_gid: u32) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Safe C-ABI stub returning null (no passwd database).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getpwuid(_uid: u32) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// `_infop` is not dereferenced; returns `-1` (`ECHILD`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn waitid(_idtype: i32, _id: i32, _infop: *mut u8, _options: i32) -> i32 {
    set_errno_ret(ECHILD)
}

/// # Safety
/// Safe C-ABI stub returning `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn unshare(_flags: i32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Safe C-ABI resolver init stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __res_init() -> i32 {
    0
}

#[cfg_attr(not(test), export_name = "__timezone")]
pub static mut C_TIMEZONE: i64 = 0;
#[cfg_attr(not(test), export_name = "tzname")]
pub static mut C_TZNAME: [*const u8; 2] =
    [c"UTC".as_ptr().cast::<u8>(), c"UTC".as_ptr().cast::<u8>()];

/// # Safety
/// Safe no-op C-ABI timezone initializer (always UTC).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn tzset() {}

/// One-shot zlib decompression (`miniz_oxide`) into `dest[0..*dest_len]`.
///
/// # Safety
/// When non-null, `source` must be valid for `source_len` bytes, `dest_len` must point to a valid
/// `u64`, and `dest` must be writable for `*dest_len` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn uncompress(
    dest: *mut u8,
    dest_len: *mut u64,
    source: *const u8,
    source_len: u64,
) -> i32 {
    use miniz_oxide::inflate::{
        core::{decompress, inflate_flags, DecompressorOxide},
        TINFLStatus,
    };
    const Z_OK: i32 = 0;
    const Z_DATA_ERROR: i32 = -3;
    const Z_BUF_ERROR: i32 = -5;
    if dest.is_null() || dest_len.is_null() || source.is_null() {
        return Z_BUF_ERROR;
    }
    let src = core::slice::from_raw_parts(source, source_len as usize);
    let out_buf = core::slice::from_raw_parts_mut(dest, *dest_len as usize);
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
        | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
    let mut decompressor = DecompressorOxide::new();
    let (status, _in_consumed, out_produced) =
        decompress(&mut decompressor, src, out_buf, 0, flags);
    match status {
        TINFLStatus::Done => {
            *dest_len = out_produced as u64;
            Z_OK
        }
        TINFLStatus::HasMoreOutput => Z_BUF_ERROR,
        _ => Z_DATA_ERROR,
    }
}

#[cfg(test)]
mod statx_tests {
    use super::{syscall, SYS_STATX};

    #[test]
    fn test_statx_returns_real_embedded_font_size_and_regular_mode() {
        // SAFETY: Opens read-only embedded VFile font, queries `SYS_STATX` with `AT_EMPTY_PATH`,
        // verifies real `stx_size` and `S_IFREG` mode, then closes the descriptor.
        unsafe {
            let fd = crate::file_io::open(c"DejaVuSans.ttf".as_ptr().cast::<u8>(), 0);
            assert!(fd >= 3, "expected valid embedded font fd, got {fd}");
            let mut statx_buf = [0u8; 256];
            let rc = syscall(
                SYS_STATX,
                fd as usize,
                c"".as_ptr() as usize,
                0x1000,
                0x7ff,
                statx_buf.as_mut_ptr() as usize,
                0,
            );
            assert_eq!(rc, 0, "SYS_STATX AT_EMPTY_PATH should succeed");
            let stx_mode = core::ptr::read_unaligned(statx_buf.as_ptr().add(28) as *const u16);
            let stx_size = core::ptr::read_unaligned(statx_buf.as_ptr().add(40) as *const u64);
            assert_eq!(stx_mode & 0o170000, 0o100000, "font must report S_IFREG");
            assert!(
                stx_size > 100_000,
                "expected full DejaVuSans.ttf size, got {stx_size}"
            );
            assert_eq!(crate::file_io::close(fd), 0);
        }
    }
}
