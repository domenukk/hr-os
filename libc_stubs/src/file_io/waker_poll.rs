use super::*;

// ==========================================================================
// Event/poll/epoll/waker stubs
// ==========================================================================

static mut DUMMY_FD_COUNTER: i32 = 115;
const WAKER_FD_MIN: i32 = 116;
const WAKER_FD_MAX: i32 = 199;
const WAKER_FD_SLOTS: usize = (WAKER_FD_MAX - WAKER_FD_MIN + 1) as usize;
static WAKER_ACTIVE: [core::sync::atomic::AtomicBool; WAKER_FD_SLOTS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; WAKER_FD_SLOTS];
static WAKER_PENDING: [core::sync::atomic::AtomicU64; WAKER_FD_SLOTS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; WAKER_FD_SLOTS];
static WAKER_PIPE_PEER: [core::sync::atomic::AtomicU32; WAKER_FD_SLOTS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; WAKER_FD_SLOTS];
static WAKER_PIPE_SLOT: [core::sync::atomic::AtomicI32; WAKER_FD_SLOTS] =
    [const { core::sync::atomic::AtomicI32::new(-1) }; WAKER_FD_SLOTS];
static WAKER_PIPE_ROLE: [core::sync::atomic::AtomicU8; WAKER_FD_SLOTS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; WAKER_FD_SLOTS];

pub const PIPE_BUF_SIZE: usize = 512;
pub const MAX_PIPES: usize = 16;
pub const PIPE_ENTRY_SIZE: usize = 32;
pub use libhr_common::kernel_layout::{MEM_PIPE_BUFFERS, MEM_PIPE_TABLE};

#[cfg(test)]
#[repr(align(8))]
struct AlignedHostPipeTable([u8; MAX_PIPES * PIPE_ENTRY_SIZE]);
#[cfg(test)]
#[repr(align(8))]
struct AlignedHostPipeBuffers([u8; MAX_PIPES * PIPE_BUF_SIZE]);

#[cfg(test)]
static mut HOST_PIPE_TABLE: AlignedHostPipeTable =
    AlignedHostPipeTable([0u8; MAX_PIPES * PIPE_ENTRY_SIZE]);
#[cfg(test)]
static mut HOST_PIPE_BUFFERS: AlignedHostPipeBuffers =
    AlignedHostPipeBuffers([0u8; MAX_PIPES * PIPE_BUF_SIZE]);

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[inline]
pub unsafe fn pipe_table_base(slot: usize) -> *mut u8 {
    let idx = slot % MAX_PIPES;
    #[cfg(not(test))]
    {
        (MEM_PIPE_TABLE + idx * PIPE_ENTRY_SIZE) as *mut u8
    }
    #[cfg(test)]
    {
        (&raw mut HOST_PIPE_TABLE.0)
            .cast::<u8>()
            .add(idx * PIPE_ENTRY_SIZE)
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[inline]
pub unsafe fn pipe_buffer_base(slot: usize) -> *mut u8 {
    let idx = slot % MAX_PIPES;
    #[cfg(not(test))]
    {
        (MEM_PIPE_BUFFERS + idx * PIPE_BUF_SIZE) as *mut u8
    }
    #[cfg(test)]
    {
        (&raw mut HOST_PIPE_BUFFERS.0)
            .cast::<u8>()
            .add(idx * PIPE_BUF_SIZE)
    }
}

/// Releases a previously allocated dummy/waker FD back to the pool.
#[inline]
pub fn release_dummy_fd(fd: i32) {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        WAKER_PIPE_SLOT[idx].store(-1, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_ROLE[idx].store(0, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_PEER[idx].store(0, core::sync::atomic::Ordering::Release);
        WAKER_PENDING[idx].store(0, core::sync::atomic::Ordering::Release);
        WAKER_ACTIVE[idx].store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Allocates a free eventfd/pipe waker descriptor in `116..=199`, returning `-1` (`EMFILE`) if full.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn next_dummy_fd() -> i32 {
    for _ in 0..WAKER_FD_SLOTS {
        DUMMY_FD_COUNTER += 1;
        if DUMMY_FD_COUNTER > WAKER_FD_MAX || DUMMY_FD_COUNTER < WAKER_FD_MIN {
            DUMMY_FD_COUNTER = WAKER_FD_MIN;
        }
        let fd = DUMMY_FD_COUNTER;
        let idx = (fd - WAKER_FD_MIN) as usize;
        if WAKER_PIPE_SLOT[idx].load(core::sync::atomic::Ordering::Acquire) < 0
            && !WAKER_ACTIVE[idx].swap(true, core::sync::atomic::Ordering::AcqRel)
        {
            WAKER_PENDING[idx].store(0, core::sync::atomic::Ordering::Release);
            WAKER_PIPE_PEER[idx].store(0, core::sync::atomic::Ordering::Release);
            WAKER_PIPE_ROLE[idx].store(0, core::sync::atomic::Ordering::Release);
            return fd;
        }
    }
    set_errno_ret(EMFILE)
}

#[inline]
pub fn waker_init(fd: i32, initval: u64) {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        WAKER_PIPE_SLOT[idx].store(-1, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_ROLE[idx].store(0, core::sync::atomic::Ordering::Release);
        WAKER_PENDING[idx].store(initval, core::sync::atomic::Ordering::Release);
    }
}

#[inline]
pub fn waker_bind_pipe(rfd: i32, wfd: i32) {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&rfd) && (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&wfd)
    {
        let r_idx = (rfd - WAKER_FD_MIN) as usize;
        let w_idx = (wfd - WAKER_FD_MIN) as usize;
        let mut chosen_slot = (r_idx / 2) % MAX_PIPES;
        unsafe {
            for s in 0..MAX_PIPES {
                let p_base = pipe_table_base(s);
                if core::ptr::read_volatile(p_base as *const u32) == 0 {
                    chosen_slot = s;
                    break;
                }
            }
            let p_base = pipe_table_base(chosen_slot);
            core::ptr::write_volatile(p_base as *mut u32, 1);
            core::ptr::write_volatile(p_base.add(4) as *mut u32, 0);
            core::ptr::write_volatile(p_base.add(8) as *mut u32, 0);
            core::ptr::write_volatile(p_base.add(12) as *mut u32, 0);
            core::ptr::write_volatile(p_base.add(16) as *mut u32, 1);
            core::ptr::write_volatile(p_base.add(20) as *mut u32, 1);
        }
        WAKER_PIPE_PEER[w_idx].store(rfd as u32, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_PEER[r_idx].store(wfd as u32, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_SLOT[r_idx].store(chosen_slot as i32, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_ROLE[r_idx].store(1, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_SLOT[w_idx].store(chosen_slot as i32, core::sync::atomic::Ordering::Release);
        WAKER_PIPE_ROLE[w_idx].store(2, core::sync::atomic::Ordering::Release);
        WAKER_PENDING[r_idx].store(0, core::sync::atomic::Ordering::Release);
        WAKER_PENDING[w_idx].store(0, core::sync::atomic::Ordering::Release);
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn waker_dup_ref(fd: i32) {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        if !WAKER_ACTIVE[idx].load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        let slot = WAKER_PIPE_SLOT[idx].load(core::sync::atomic::Ordering::Acquire);
        let role = WAKER_PIPE_ROLE[idx].load(core::sync::atomic::Ordering::Acquire);
        if slot >= 0 && (slot as usize) < MAX_PIPES {
            let p_base = pipe_table_base(slot as usize);
            if role == 1 {
                let r = core::ptr::read_volatile(p_base.add(16) as *const u32);
                core::ptr::write_volatile(p_base.add(16) as *mut u32, r.saturating_add(1));
            } else if role == 2 {
                let w = core::ptr::read_volatile(p_base.add(20) as *const u32);
                core::ptr::write_volatile(p_base.add(20) as *mut u32, w.saturating_add(1));
            }
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn waker_close(fd: i32) {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        if !WAKER_ACTIVE[idx].load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        let slot = WAKER_PIPE_SLOT[idx].load(core::sync::atomic::Ordering::Acquire);
        let role = WAKER_PIPE_ROLE[idx].load(core::sync::atomic::Ordering::Acquire);
        if slot >= 0 && (slot as usize) < MAX_PIPES {
            let p_base = pipe_table_base(slot as usize);
            let mut rem_for_role = 0u32;
            if role == 1 {
                let r = core::ptr::read_volatile(p_base.add(16) as *const u32);
                rem_for_role = r.saturating_sub(1);
                core::ptr::write_volatile(p_base.add(16) as *mut u32, rem_for_role);
            } else if role == 2 {
                let w = core::ptr::read_volatile(p_base.add(20) as *const u32);
                rem_for_role = w.saturating_sub(1);
                core::ptr::write_volatile(p_base.add(20) as *mut u32, rem_for_role);
            }
            if rem_for_role == 0 {
                release_dummy_fd(fd);
            }
            let rem_r = core::ptr::read_volatile(p_base.add(16) as *const u32);
            let rem_w = core::ptr::read_volatile(p_base.add(20) as *const u32);
            if rem_r == 0 && rem_w == 0 {
                core::ptr::write_volatile(p_base as *mut u32, 0);
                core::ptr::write_volatile(p_base.add(4) as *mut u32, 0);
                core::ptr::write_volatile(p_base.add(8) as *mut u32, 0);
                core::ptr::write_volatile(p_base.add(12) as *mut u32, 0);
            }
        } else {
            release_dummy_fd(fd);
        }
    }
}

const PIPE_WRITE_MAX_YIELDS: usize = 64;

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn pipe_slot_peek_bytes(slot: usize, dst: &mut [u8]) -> usize {
    let s = slot % MAX_PIPES;
    let p_base = pipe_table_base(s);
    if core::ptr::read_volatile(p_base as *const u32) == 0 {
        return 0;
    }
    let head = core::ptr::read_volatile(p_base.add(4) as *const u32) as usize;
    let cnt = core::ptr::read_volatile(p_base.add(12) as *const u32) as usize;
    let to_copy = dst.len().min(cnt).min(PIPE_BUF_SIZE);
    let buf_base = pipe_buffer_base(s);
    for (i, out_byte) in dst.iter_mut().take(to_copy).enumerate() {
        *out_byte = core::ptr::read_volatile(buf_base.add((head + i) & (PIPE_BUF_SIZE - 1)));
    }
    to_copy
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_pipe_read_drain(slot: usize, dst: &mut [u8]) -> usize {
    let s = slot % MAX_PIPES;
    let p_base = pipe_table_base(s);
    if core::ptr::read_volatile(p_base as *const u32) == 0 {
        return 0;
    }
    let head = core::ptr::read_volatile(p_base.add(4) as *const u32) as usize;
    let cnt = core::ptr::read_volatile(p_base.add(12) as *const u32) as usize;
    let n = dst.len().min(cnt).min(PIPE_BUF_SIZE);
    let buf_base = pipe_buffer_base(s);
    for (i, out_byte) in dst.iter_mut().take(n).enumerate() {
        *out_byte = core::ptr::read_volatile(buf_base.add((head + i) & (PIPE_BUF_SIZE - 1)));
    }
    core::ptr::write_volatile(
        p_base.add(4) as *mut u32,
        ((head + n) & (PIPE_BUF_SIZE - 1)) as u32,
    );
    core::ptr::write_volatile(p_base.add(12) as *mut u32, (cnt - n) as u32);
    n
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_pipe_rpc(
    op: &[u8],
    slot: usize,
    raw_data: &[u8],
    len: usize,
    oldfd: i32,
    newfd: i32,
) {
    let s = slot % MAX_PIPES;
    let p_base = pipe_table_base(s);
    if op == b"open" {
        core::ptr::write_volatile(p_base as *mut u32, 1);
        core::ptr::write_volatile(p_base.add(4) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(8) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(12) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(16) as *mut u32, 1);
        core::ptr::write_volatile(p_base.add(20) as *mut u32, 1);
    } else if op == b"write" {
        core::ptr::write_volatile(p_base as *mut u32, 1);
        let tail = core::ptr::read_volatile(p_base.add(8) as *const u32) as usize;
        let cnt = core::ptr::read_volatile(p_base.add(12) as *const u32) as usize;
        let avail = PIPE_BUF_SIZE.saturating_sub(cnt);
        let buf_base = pipe_buffer_base(s);
        let n = if !raw_data.is_empty() {
            let is_hex = raw_data.len().is_multiple_of(2)
                && raw_data.iter().all(|&b| decode_hex_nibble(b).is_some());
            if is_hex {
                let pairs = (raw_data.len() / 2).min(avail);
                let mut written = 0usize;
                for i in 0..pairs {
                    if let (Some(hi), Some(lo)) = (
                        decode_hex_nibble(raw_data[i * 2]),
                        decode_hex_nibble(raw_data[i * 2 + 1]),
                    ) {
                        core::ptr::write_volatile(
                            buf_base.add((tail + written) & (PIPE_BUF_SIZE - 1)),
                            (hi << 4) | lo,
                        );
                        written += 1;
                    }
                }
                written
            } else {
                let take = raw_data.len().min(avail);
                for (i, &b) in raw_data.iter().take(take).enumerate() {
                    core::ptr::write_volatile(buf_base.add((tail + i) & (PIPE_BUF_SIZE - 1)), b);
                }
                take
            }
        } else {
            0
        };
        core::ptr::write_volatile(
            p_base.add(8) as *mut u32,
            ((tail + n) & (PIPE_BUF_SIZE - 1)) as u32,
        );
        core::ptr::write_volatile(p_base.add(12) as *mut u32, (cnt + n) as u32);
    } else if op == b"read" {
        let mut scratch = [0u8; PIPE_BUF_SIZE];
        let req = len.min(PIPE_BUF_SIZE);
        let drained = kernel_pipe_read_drain(slot, &mut scratch[..req]);
        if drained == 0 && req > 0 && crate::is_serial_verbose() {
            crate::serial_log(b"[PIPE] read drain returned 0 bytes");
        }
    } else if op == b"dup2" {
        if oldfd >= 0
            && newfd >= 0
            && (newfd as usize) < super::MAX_DUP_FDS
            && super::dup2(oldfd, newfd) < 0
            && crate::is_serial_verbose()
        {
            crate::serial_log(b"[PIPE] dup2 failed");
        }
    } else if op == b"close" {
        core::ptr::write_volatile(p_base as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(4) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(8) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(12) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(16) as *mut u32, 0);
        core::ptr::write_volatile(p_base.add(20) as *mut u32, 0);
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn count_active_pipes() -> u64 {
    let mut active = 0u64;
    for s in 0..MAX_PIPES {
        let p_base = pipe_table_base(s);
        if core::ptr::read_volatile(p_base as *const u32) != 0 {
            active += 1;
        }
    }
    active
}

#[inline]
pub fn waker_is_readable(fd: i32) -> bool {
    (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd)
        && WAKER_ACTIVE[(fd - WAKER_FD_MIN) as usize].load(core::sync::atomic::Ordering::Acquire)
        && WAKER_PENDING[(fd - WAKER_FD_MIN) as usize].load(core::sync::atomic::Ordering::Acquire)
            > 0
}

#[inline]
pub(crate) fn waker_is_active(fd: i32) -> bool {
    (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd)
        && WAKER_ACTIVE[(fd - WAKER_FD_MIN) as usize].load(core::sync::atomic::Ordering::Acquire)
}

#[inline]
pub(crate) fn epoll_is_active(fd: i32) -> bool {
    if fd < EPOLL_BASE || fd >= EPOLL_BASE + MAX_EPOLL_FDS as i32 {
        return false;
    }
    let idx = (fd - EPOLL_BASE) as usize;
    let _lock = EpollTableGuard::acquire();
    let table = unsafe { crate::static_ref(&raw const EPOLLS) };
    idx < table.len() && table[idx].active
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
pub unsafe fn waker_write(fd: i32, buf: *const u8, count: usize) -> isize {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        if !WAKER_ACTIVE[idx].load(core::sync::atomic::Ordering::Acquire) {
            return set_errno_ret(EBADF) as isize;
        }
        let slot = WAKER_PIPE_SLOT[idx].load(core::sync::atomic::Ordering::Acquire);
        if slot >= 0 && (slot as usize) < MAX_PIPES {
            let p_base = pipe_table_base(slot as usize);
            if core::ptr::read_volatile(p_base as *const u32) == 0 {
                *crate::__errno_location() = crate::errno_impl::EBADF;
                return -1;
            }
            if core::ptr::read_volatile(p_base.add(16) as *const u32) == 0 {
                *crate::__errno_location() = crate::errno_impl::EPIPE;
                return -1;
            }
            if count == 0 {
                return 0;
            }
            if !crate::process::access_ok_read(buf as u64, count as u64) {
                return crate::errno_impl::set_errno_ret(crate::errno_impl::EFAULT) as isize;
            }
            let buf_base = pipe_buffer_base(slot as usize);
            let mut written = 0usize;
            let mut yields = 0usize;
            while written < count {
                if core::ptr::read_volatile(p_base.add(16) as *const u32) == 0 {
                    if written > 0 {
                        return written as isize;
                    }
                    *crate::__errno_location() = crate::errno_impl::EPIPE;
                    return -1;
                }
                let tail = core::ptr::read_volatile(p_base.add(8) as *const u32) as usize;
                let cnt = core::ptr::read_volatile(p_base.add(12) as *const u32) as usize;
                let avail = PIPE_BUF_SIZE.saturating_sub(cnt);
                if avail == 0 {
                    if yields < PIPE_WRITE_MAX_YIELDS
                        && core::ptr::read_volatile(p_base.add(16) as *const u32) > 0
                    {
                        yields += 1;
                        crate::pthread::sleep_yield();
                        #[cfg(test)]
                        std::thread::yield_now();
                        continue;
                    }
                    if written > 0 {
                        return written as isize;
                    }
                    *crate::__errno_location() = crate::errno_impl::EAGAIN;
                    return -1;
                }
                let chunk = (count - written).min(avail);
                if !buf.is_null() {
                    let _smap = crate::process::SmapUserAccessGuard::enter();
                    for i in 0..chunk {
                        let b = *buf.add(written + i);
                        core::ptr::write_volatile(
                            buf_base.add((tail + i) & (PIPE_BUF_SIZE - 1)),
                            b,
                        );
                    }
                }
                core::ptr::write_volatile(
                    p_base.add(8) as *mut u32,
                    ((tail + chunk) & (PIPE_BUF_SIZE - 1)) as u32,
                );
                let new_cnt = cnt + chunk;
                core::ptr::write_volatile(p_base.add(12) as *mut u32, new_cnt as u32);
                let peer = WAKER_PIPE_PEER[idx].load(core::sync::atomic::Ordering::Acquire) as i32;
                if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&peer) {
                    WAKER_PENDING[(peer - WAKER_FD_MIN) as usize]
                        .store(new_cnt as u64, core::sync::atomic::Ordering::Release);
                }
                written += chunk;
                yields = 0;
                if written < count && core::ptr::read_volatile(p_base.add(16) as *const u32) > 0 {
                    yields += 1;
                    crate::pthread::sleep_yield();
                    #[cfg(test)]
                    std::thread::yield_now();
                }
            }
            return written as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_read(buf as u64, count as u64) {
            return crate::errno_impl::set_errno_ret(crate::errno_impl::EFAULT) as isize;
        }
        let peer = WAKER_PIPE_PEER[idx].load(core::sync::atomic::Ordering::Acquire) as i32;
        let target_fd = if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&peer) {
            peer
        } else {
            fd
        };
        WAKER_PENDING[(target_fd - WAKER_FD_MIN) as usize]
            .fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    count as isize
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn waker_read(fd: i32, buf: *mut u8, count: usize) -> isize {
    if (WAKER_FD_MIN..=WAKER_FD_MAX).contains(&fd) {
        let idx = (fd - WAKER_FD_MIN) as usize;
        if !WAKER_ACTIVE[idx].load(core::sync::atomic::Ordering::Acquire) {
            return set_errno_ret(EBADF) as isize;
        }
        let slot = WAKER_PIPE_SLOT[idx].load(core::sync::atomic::Ordering::Acquire);
        if slot >= 0 && (slot as usize) < MAX_PIPES {
            let p_base = pipe_table_base(slot as usize);
            if core::ptr::read_volatile(p_base as *const u32) == 0 {
                *crate::__errno_location() = crate::errno_impl::EBADF;
                return -1;
            }
            if count == 0 {
                return 0;
            }
            if !crate::process::access_ok_write(buf as u64, count as u64) {
                return crate::errno_impl::set_errno_ret(crate::errno_impl::EFAULT) as isize;
            }
            let head = core::ptr::read_volatile(p_base.add(4) as *const u32) as usize;
            let cnt = core::ptr::read_volatile(p_base.add(12) as *const u32) as usize;
            if cnt == 0 {
                WAKER_PENDING[idx].store(0, core::sync::atomic::Ordering::Release);
                if core::ptr::read_volatile(p_base.add(20) as *const u32) == 0 {
                    return 0;
                }
                *crate::__errno_location() = crate::errno_impl::EAGAIN;
                return -1;
            }
            let to_read = count.min(cnt);
            let buf_base = pipe_buffer_base(slot as usize);
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                for i in 0..to_read {
                    let b =
                        core::ptr::read_volatile(buf_base.add((head + i) & (PIPE_BUF_SIZE - 1)));
                    *buf.add(i) = b;
                }
            }
            core::ptr::write_volatile(
                p_base.add(4) as *mut u32,
                ((head + to_read) & (PIPE_BUF_SIZE - 1)) as u32,
            );
            let rem = cnt - to_read;
            core::ptr::write_volatile(p_base.add(12) as *mut u32, rem as u32);
            WAKER_PENDING[idx].store(rem as u64, core::sync::atomic::Ordering::Release);
            return to_read as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return crate::errno_impl::set_errno_ret(crate::errno_impl::EFAULT) as isize;
        }
        let prev = WAKER_PENDING[idx].swap(0, core::sync::atomic::Ordering::Acquire);
        if prev == 0 {
            *crate::__errno_location() = crate::errno_impl::EAGAIN;
            return -1;
        }
        let bytes = prev.to_le_bytes();
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::write_bytes(buf, 0, count);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, count.min(8));
        }
        return count as isize;
    }
    0
}

#[repr(C)]
#[derive(Copy, Clone)]
struct pollfd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn poll(fds: *mut u8, nfds: u64, timeout: i32) -> i32 {
    if nfds > 0 {
        let Some(bytes) = nfds.checked_mul(core::mem::size_of::<pollfd>() as u64) else {
            return set_errno_ret(EINVAL);
        };
        if !crate::process::access_ok_write(fds as u64, bytes) {
            return set_errno_ret(EFAULT);
        }
    }
    let pollfds = fds as *mut pollfd;
    let mut iterations = 0;
    loop {
        crate::pthread::sleep_yield();
        let mut ready = 0;
        for i in 0..nfds as usize {
            let mut p = {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::read_unaligned(pollfds.add(i))
            };
            p.revents = 0;
            if p.fd >= 0 && crate::net::has_data(p.fd) {
                p.revents = p.events & 1; // POLLIN = 1
                if p.revents != 0 {
                    ready += 1;
                }
            }
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::write_unaligned(pollfds.add(i), p);
        }
        if ready > 0 || timeout == 0 {
            return ready;
        }
        iterations += 1;
        if iterations > 100 && timeout > 0 {
            return 0;
        }
    }
}

const EPOLL_BASE: i32 = 2000;
/// Epoll FD span (`2000..3000`, strictly disjoint from `VFILE_FD_BASE = 3000`).
const MAX_EPOLL_FDS: usize = 1000;
const _: () = {
    assert!(EPOLL_BASE + (MAX_EPOLL_FDS as i32) <= super::VFILE_FD_BASE);
};
static EPOLL_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

struct EpollTableGuard;

impl EpollTableGuard {
    #[inline]
    fn acquire() -> Self {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        while EPOLL_LOCK.load(Relaxed) || EPOLL_LOCK.swap(true, Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for EpollTableGuard {
    #[inline]
    fn drop(&mut self) {
        EPOLL_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[repr(C, packed)]
struct epoll_event {
    events: u32,
    data: u64,
}

#[derive(Copy, Clone)]
struct EpollItem {
    fd: i32,
    events: u32,
    data: u64,
}

struct EpollInst {
    active: bool,
    items: alloc::vec::Vec<EpollItem>,
}

static mut EPOLLS: alloc::vec::Vec<EpollInst> = alloc::vec::Vec::new();

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn epoll_create(_size: i32) -> i32 {
    epoll_create1(0)
}

/// Releases an `epoll` instance allocated by `epoll_create1` when `close(epfd)` is called.
pub(super) unsafe fn epoll_close(epfd: i32) -> bool {
    if epfd < EPOLL_BASE || epfd >= EPOLL_BASE + MAX_EPOLL_FDS as i32 {
        return false;
    }
    let idx = (epfd - EPOLL_BASE) as usize;
    let drained = {
        let _lock = EpollTableGuard::acquire();
        let table = crate::static_mut(&raw mut EPOLLS);
        if idx >= table.len() || !table[idx].active {
            return false;
        }
        table[idx].active = false;
        core::mem::take(&mut table[idx].items)
    };
    drop(drained);
    true
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn epoll_create1(_flags: i32) -> i32 {
    let _lock = EpollTableGuard::acquire();
    let table = crate::static_mut(&raw mut EPOLLS);
    for (idx, inst) in table.iter_mut().enumerate() {
        if !inst.active {
            inst.active = true;
            inst.items.clear();
            return EPOLL_BASE + idx as i32;
        }
    }
    if table.len() >= MAX_EPOLL_FDS {
        return set_errno_ret(EMFILE);
    }
    if let Err(_oom) = table.try_reserve(1) {
        return set_errno_ret(ENOMEM);
    }
    let idx = table.len();
    table.push(EpollInst {
        active: true,
        items: alloc::vec::Vec::new(),
    });
    EPOLL_BASE + idx as i32
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut u8) -> i32 {
    if epfd < EPOLL_BASE || epfd >= EPOLL_BASE + MAX_EPOLL_FDS as i32 {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EBADF);
    }
    let idx = (epfd - EPOLL_BASE) as usize;
    if op == 1 || op == 3 {
        // EPOLL_CTL_ADD = 1, EPOLL_CTL_MOD = 3
        if !crate::process::access_ok_read(event as u64, core::mem::size_of::<epoll_event>() as u64)
        {
            return set_errno_ret(EFAULT);
        }
        let ev = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(event as *const epoll_event)
        };
        let _lock = EpollTableGuard::acquire();
        let table = crate::static_mut(&raw mut EPOLLS);
        if idx >= table.len() || !table[idx].active {
            return set_errno_ret(EBADF);
        }
        let items = &mut table[idx].items;
        for item in items.iter_mut() {
            if item.fd == fd {
                item.events = ev.events;
                item.data = ev.data;
                return 0;
            }
        }
        if let Err(_oom) = items.try_reserve(1) {
            return set_errno_ret(ENOMEM);
        }
        items.push(EpollItem {
            fd,
            events: ev.events,
            data: ev.data,
        });
        return 0;
    } else if op == 2 {
        // EPOLL_CTL_DEL = 2
        let _lock = EpollTableGuard::acquire();
        let table = crate::static_mut(&raw mut EPOLLS);
        if idx >= table.len() || !table[idx].active {
            return set_errno_ret(EBADF);
        }
        let items = &mut table[idx].items;
        if let Some(pos) = items.iter().position(|item| item.fd == fd) {
            items.swap_remove(pos);
            return 0;
        }
    }
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn epoll_wait(
    epfd: i32,
    events: *mut u8,
    maxevents: i32,
    timeout: i32,
) -> i32 {
    if epfd < EPOLL_BASE || epfd >= EPOLL_BASE + MAX_EPOLL_FDS as i32 {
        return set_errno_ret(EBADF);
    }
    if maxevents <= 0 {
        return set_errno_ret(EINVAL);
    }
    let Some(ev_bytes) = (maxevents as u64).checked_mul(core::mem::size_of::<epoll_event>() as u64)
    else {
        return set_errno_ret(EINVAL);
    };
    if !crate::process::access_ok_write(events as u64, ev_bytes) {
        return set_errno_ret(EFAULT);
    }
    let idx = (epfd - EPOLL_BASE) as usize;
    let out = events as *mut epoll_event;
    let vnet_end = crate::net::VNET_BASE + crate::net::MAX_VNET as i32;
    let mut snapshot = alloc::vec::Vec::new();
    let mut iterations = 0;
    loop {
        crate::pthread::sleep_yield();
        snapshot.clear();
        {
            let _lock = EpollTableGuard::acquire();
            let table = crate::static_ref(&raw const EPOLLS);
            if idx >= table.len() || !table[idx].active {
                return set_errno_ret(EBADF);
            }
            if let Err(_oom) = snapshot.try_reserve(table[idx].items.len()) {
                return set_errno_ret(ENOMEM);
            }
            snapshot.extend_from_slice(&table[idx].items);
        }
        let mut count = 0;
        for item in &snapshot {
            if count >= maxevents as usize {
                break;
            }
            let fd = item.fd;
            let mut ready_events: u32 = 0;

            // Kernel TCP sockets (100-115)
            if (100..=115).contains(&fd) {
                if crate::net::kernel_has_data(fd) {
                    ready_events |= 1; // EPOLLIN
                }
                if crate::net::kernel_is_connected(fd) {
                    ready_events |= 4; // EPOLLOUT
                }
            }
            // IPC sockets (10000-11023)
            else if (10000..11024).contains(&fd) {
                if crate::net::has_data(fd) {
                    ready_events |= 1; // EPOLLIN
                }
            }
            // VNET sockets (20000..20000+MAX_VNET)
            else if (crate::net::VNET_BASE..vnet_end).contains(&fd) {
                if crate::net::vnet_is_connected(fd) {
                    ready_events |= 4; // EPOLLOUT
                }
                if crate::net::has_data(fd) {
                    ready_events |= 1; // EPOLLIN
                }
            }
            // stateful eventfd / pipe waker fds (116-199)
            else if (116..=199).contains(&fd) {
                if waker_is_readable(fd) {
                    ready_events |= 1; // EPOLLIN only when signaled
                }
                ready_events |= 4; // EPOLLOUT
            }

            // Only report events that the caller registered interest in
            let reported = ready_events & item.events;
            if reported != 0 {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::write_unaligned(
                    out.add(count),
                    epoll_event {
                        events: reported,
                        data: item.data,
                    },
                );
                count += 1;
            }
        }
        if count > 0 || timeout == 0 {
            return count as i32;
        }
        iterations += 1;
        if iterations > 100 && timeout > 0 {
            return 0;
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn eventfd(initval: u32, _flags: i32) -> i32 {
    let fd = next_dummy_fd();
    if fd >= 0 {
        waker_init(fd, initval as u64);
    }
    fd
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn eventfd2(initval: u32, _flags: i32) -> i32 {
    eventfd(initval, _flags)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sendfile(
    _out_fd: i32,
    _in_fd: i32,
    _offset: *mut i64,
    _count: usize,
) -> isize {
    *crate::__errno_location() = ENOSYS;
    -1
}

// ==========================================================================
// Sync, temp, directory, and path operations
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn futimens(_fd: i32, _times: *const u8) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn utimensat(
    _dirfd: i32,
    _pathname: *const u8,
    _times: *const u8,
    _flags: i32,
) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn utimes(_filename: *const u8, _times: *const u8) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn umask(_mask: u32) -> u32 {
    0o022 // Return old umask
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkstemp(_template: *mut u8) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkdtemp(_template: *mut u8) -> *mut u8 {
    *crate::__errno_location() = ENOSYS;
    core::ptr::null_mut()
}
