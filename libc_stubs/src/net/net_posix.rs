//! POSIX `socket` / `socketpair` / `connect` / `sendmsg` / `recvmsg` / `send` / `recv` / `sockopt`
//! entry points routing across kernel TCP (`100..115`), IPC socketpairs (`10000+`), and `VNET` (`20000+`).

use super::*;

#[repr(C)]
#[derive(Copy, Clone)]
struct iovec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct msghdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad1: u32,
    msg_iov: *const iovec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad2: i32,
}

struct PacketNode {
    next: *mut PacketNode,
    offset: usize,
    len: usize,
    data: *mut u8,
    cmsg_fds: [i32; 8],
    cmsg_count: usize,
}

struct Queue {
    head: *mut PacketNode,
    tail: *mut PacketNode,
    queued_bytes: usize,
    queued_nodes: usize,
}

const EMPTY_QUEUE: Queue = Queue {
    head: core::ptr::null_mut(),
    tail: core::ptr::null_mut(),
    queued_bytes: 0,
    queued_nodes: 0,
};
static mut QUEUES: [Queue; MAX_SOCKETS] = [EMPTY_QUEUE; MAX_SOCKETS];
static mut UNIX_SO_SNDBUF: [usize; MAX_SOCKETS] = [DEFAULT_UNIX_SO_SNDBUF; MAX_SOCKETS];
static mut UNIX_IS_DGRAM: [bool; MAX_SOCKETS] = [false; MAX_SOCKETS];
static UNIX_QUEUE_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static UNIX_SLOT_BITMAP: [core::sync::atomic::AtomicU64; MAX_SOCKETS / 64] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_SOCKETS / 64];

const MAX_MSG_IOVLEN: usize = 1024;
const SOL_SOCKET: i32 = 1;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SCM_RIGHTS: i32 = 1;
const CMSG_HDR_SIZE: usize = 16;
const MAX_CMSG_FDS: usize = 8;
const SOCK_TYPE_MASK: i32 = 0x0F;
const SOCK_DGRAM_TYPE: i32 = 2;
pub const DEFAULT_UNIX_SO_SNDBUF: usize = 212_992;
pub const MIN_UNIX_SO_SNDBUF: usize = 4096;
pub const MAX_UNIX_SO_SNDBUF: usize = 4 * 1024 * 1024;
const MAX_UNIX_QUEUE_NODES: usize = 256;
const UNIX_TX_WAKE_TAG: u64 = 1u64 << 40;
pub const MSG_PEEK: i32 = 0x02;
pub const MSG_CTRUNC: i32 = 0x08;
pub const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;

#[inline]
fn is_unix_slot_allocated(fd: i32) -> bool {
    if !is_unix_fd(fd) {
        return false;
    }
    let idx = (fd - SOCKET_BASE) as usize;
    let word = UNIX_SLOT_BITMAP[idx / 64].load(core::sync::atomic::Ordering::Acquire);
    (word & (1u64 << (idx % 64))) != 0
}

/// Returns `true` when `fd` refers to an allocated `AF_UNIX`, kernel TCP/UDP, or VNET socket.
pub(crate) unsafe fn is_open_socket_fd(fd: i32) -> bool {
    if is_unix_fd(fd) {
        return is_unix_slot_allocated(fd);
    }
    if is_kernel_fd(fd) {
        let idx = (fd - KERNEL_FD_BASE) as usize;
        return kern_read_u32(MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE) != SOCK_STATE_CLOSED;
    }
    if fd >= VNET_BASE && fd < VNET_BASE + MAX_VNET as i32 {
        return vnet_is_active(fd);
    }
    false
}

/// Validates that an `SCM_RIGHTS` file descriptor refers to an active, open descriptor.
unsafe fn is_valid_scm_rights_fd(fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    if (0..=2).contains(&fd) {
        return true;
    }
    if is_open_socket_fd(fd) {
        return true;
    }
    crate::file_io::is_open_file_or_pipe_fd(fd)
}

pub(super) struct UnixQueueGuard;

impl UnixQueueGuard {
    #[inline]
    pub(super) fn acquire() -> Self {
        use core::sync::atomic::Ordering;
        while UNIX_QUEUE_LOCK.load(Ordering::Relaxed)
            || UNIX_QUEUE_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for UnixQueueGuard {
    #[inline]
    fn drop(&mut self) {
        UNIX_QUEUE_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

pub(super) fn alloc_unix_socket_slot() -> Option<i32> {
    use core::sync::atomic::Ordering;
    for (w, word) in UNIX_SLOT_BITMAP.iter().enumerate() {
        let mut cur = word.load(Ordering::Acquire);
        loop {
            if cur == u64::MAX {
                break;
            }
            let bit_idx = (!cur).trailing_zeros() as usize;
            let mask = 1u64 << bit_idx;
            match word.compare_exchange_weak(cur, cur | mask, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_prev) => return Some(SOCKET_BASE + (w * 64 + bit_idx) as i32),
                Err(observed) => cur = observed,
            }
        }
    }
    None
}

/// Drains and frees all unread `PacketNode`s in `fd`'s queue and returns its slot to `UNIX_SLOT_BITMAP`.
pub(super) unsafe fn drain_and_release_unix_slot(fd: i32) {
    if !is_unix_fd(fd) {
        return;
    }
    let idx = (fd - SOCKET_BASE) as usize;
    let mut head = {
        let _lock = UnixQueueGuard::acquire();
        let h = QUEUES[idx].head;
        QUEUES[idx] = EMPTY_QUEUE;
        UNIX_SO_SNDBUF[idx] = DEFAULT_UNIX_SO_SNDBUF;
        UNIX_IS_DGRAM[idx] = false;
        h
    };
    while !head.is_null() {
        let next = (*head).next;
        if !(*head).data.is_null() {
            crate::memory::free((*head).data);
        }
        crate::memory::free(head as *mut u8);
        head = next;
    }
    let word = idx / 64;
    let mask = 1u64 << (idx % 64);
    UNIX_SLOT_BITMAP[word].fetch_and(!mask, core::sync::atomic::Ordering::Release);
}

/// Returns `true` when socket `fd` has readable payload bytes queued.
///
/// # Safety
/// Reads bare-metal VNET, kernel socket, or IPC queue state.
pub unsafe fn has_data(fd: i32) -> bool {
    if fd >= VNET_BASE && fd < VNET_BASE + MAX_VNET as i32 {
        return vnet_has_data(fd);
    }
    if is_kernel_fd(fd) {
        return kernel_has_data(fd);
    }
    if fd >= SOCKET_BASE && fd < SOCKET_BASE + MAX_SOCKETS as i32 {
        !QUEUES[(fd - SOCKET_BASE) as usize].head.is_null()
    } else {
        fd >= 0
    }
}

/// Allocates an `AF_UNIX`, `AF_INET`, or `AF_INET6` socket descriptor.
///
/// # Safety
/// Updates global socket allocation tables in bare-metal network state.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn socket(domain: i32, _type: i32, _protocol: i32) -> i32 {
    if domain == 1 {
        let Some(fd) = alloc_unix_socket_slot() else {
            return set_errno_ret(EMFILE);
        };
        reset_unix_slot_metadata(fd);
        let sidx = (fd - SOCKET_BASE) as usize;
        UNIX_SO_SNDBUF[sidx] = DEFAULT_UNIX_SO_SNDBUF;
        UNIX_IS_DGRAM[sidx] = (_type & SOCK_TYPE_MASK) == SOCK_DGRAM_TYPE;
        set_unix_socket_nonblocking(fd, (_type & SOCK_NONBLOCK) != 0);
        crate::serial_log(b"[IPC] socket(AF_UNIX) -> IPC socket\r\n");
        return fd;
    }
    if domain == 2 || domain == 10 {
        #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
        {
            return set_errno_ret(EAFNOSUPPORT);
        }
        #[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
        {
            if USE_KERNEL_SOCKETS {
                let fd = kernel_socket_alloc(domain as u32);
                if fd >= 0 {
                    // Only SOCK_NONBLOCK (0x800) enables non-blocking mode; SOCK_CLOEXEC (0x80000) MUST NOT!
                    if (_type & SOCK_NONBLOCK) != 0 {
                        set_kernel_socket_nonblocking(fd, true);
                    }
                    crate::serial_log(b"[NET] socket(AF_INET) -> kernel socket\r\n");
                    return fd;
                }
                crate::serial_log(b"[NET] socket(AF_INET) -> VNET fallback (kernel full)\r\n");
            }
            return vnet_socket();
        }
    }
    set_errno_ret(EAFNOSUPPORT)
}

/// Creates a connected pair of `AF_UNIX` IPC sockets in `sv[0..2]`.
///
/// # Safety
/// `sv` must point to 8 writable bytes (`access_ok_write`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn socketpair(_domain: i32, _type: i32, _protocol: i32, sv: *mut i32) -> i32 {
    if !crate::process::access_ok_write(sv as u64, 8) {
        return set_errno_ret(EFAULT);
    }
    let Some(fd1) = alloc_unix_socket_slot() else {
        return set_errno_ret(EMFILE);
    };
    let Some(fd2) = alloc_unix_socket_slot() else {
        drain_and_release_unix_slot(fd1);
        return set_errno_ret(EMFILE);
    };
    register_socketpair_peers(fd1, fd2);
    let is_dgram = (_type & SOCK_TYPE_MASK) == SOCK_DGRAM_TYPE;
    for fd in [fd1, fd2] {
        let sidx = (fd - SOCKET_BASE) as usize;
        UNIX_SO_SNDBUF[sidx] = DEFAULT_UNIX_SO_SNDBUF;
        UNIX_IS_DGRAM[sidx] = is_dgram;
    }
    if (_type & SOCK_NONBLOCK) != 0 {
        set_unix_socket_nonblocking(fd1, true);
        set_unix_socket_nonblocking(fd2, true);
    }
    {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        *sv = fd1;
        *sv.add(1) = fd2;
    }
    0
}

/// Connects `sockfd` to `addr` (`AF_UNIX`, loopback, E1000 kernel TCP, or VNET).
///
/// # Safety
/// `addr` must be readable for `addrlen` bytes (`access_ok_read`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn connect(sockfd: i32, addr: *const u8, addrlen: u32) -> i32 {
    if !crate::process::access_ok_read(addr as u64, addrlen as u64) {
        return set_errno_ret(EFAULT);
    }
    let family = if addrlen >= 2 {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::read_unaligned(addr.cast::<u16>())
    } else {
        0
    };
    if is_unix_fd(sockfd) || family == 1 {
        return unix_connect(sockfd, addr, addrlen);
    }
    let sa_opt = if addrlen >= 16 {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        Some(core::ptr::read_unaligned(addr.cast::<sockaddr_in>()))
    } else {
        None
    };
    if let Some(ref sa) = sa_opt {
        let ip = sa.sin_addr;
        let port = u16::from_be(sa.sin_port);
        crate::serial_write(b"[NET] connect fd=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(sockfd as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" ip=");
        let mut ipbuf = [0u8; 10];
        let s = crate::format_u32(ip & 0xFF, &mut ipbuf);
        crate::serial_write(s);
        crate::serial_write(b".");
        let s = crate::format_u32((ip >> 8) & 0xFF, &mut ipbuf);
        crate::serial_write(s);
        crate::serial_write(b".");
        let s = crate::format_u32((ip >> 16) & 0xFF, &mut ipbuf);
        crate::serial_write(s);
        crate::serial_write(b".");
        let s = crate::format_u32((ip >> 24) & 0xFF, &mut ipbuf);
        crate::serial_write(s);
        crate::serial_write(b":");
        let s = crate::format_u32(port as u32, &mut ipbuf);
        crate::serial_write(s);
        crate::serial_write(b"\r\n");
    }

    if is_kernel_fd(sockfd) {
        let Some(sa) = sa_opt else {
            return set_errno_ret(EINVAL);
        };
        if sa.sin_family != 2 {
            return set_errno_ret(EAFNOSUPPORT);
        }
        let ip = sa.sin_addr;
        let port = u16::from_be(sa.sin_port);
        let dest_ip = [
            (ip & 0xFF) as u8,
            ((ip >> 8) & 0xFF) as u8,
            ((ip >> 16) & 0xFF) as u8,
            ((ip >> 24) & 0xFF) as u8,
        ];
        if let Some(rc) = inet_try_loopback_connect(sockfd, dest_ip, port) {
            return rc;
        }
        let result = kernel_tcp_connect(sockfd, dest_ip, port);
        if result < 0 {
            *crate::__errno_location() = -result;
            return -1;
        }
        return 0;
    }

    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        return vnet_connect(sockfd);
    }
    set_errno_ret(ECONNREFUSED)
}

pub(super) unsafe fn validate_optional_sockaddr_out(
    addr: *mut u8,
    addrlen: *mut u32,
) -> Result<(), i32> {
    if !addr.is_null() {
        if addrlen.is_null() {
            return Err(EINVAL);
        }
        if !crate::process::access_ok_write(addrlen as u64, 4) {
            return Err(EFAULT);
        }
        let cap = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            *addrlen
        };
        if cap > 0 && !crate::process::access_ok_write(addr as u64, cap as u64) {
            return Err(EFAULT);
        }
    }
    Ok(())
}

pub(super) unsafe fn validate_required_out_buf_with_len(
    buf: *mut u8,
    len_ptr: *mut u32,
) -> Result<u32, i32> {
    if len_ptr.is_null() {
        return Err(if buf.is_null() { EFAULT } else { EINVAL });
    }
    if !crate::process::access_ok_write(len_ptr as u64, 4) {
        return Err(EFAULT);
    }
    let cap = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        *len_ptr
    };
    if cap > 0 && !crate::process::access_ok_write(buf as u64, cap as u64) {
        return Err(EFAULT);
    }
    Ok(cap)
}

unsafe fn validate_sendmsg_hdr(msg: *const u8) -> Result<(msghdr, usize), i32> {
    if !crate::process::access_ok_read(msg as u64, core::mem::size_of::<msghdr>() as u64) {
        return Err(EFAULT);
    }
    let hdr = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::read_unaligned(msg as *const msghdr)
    };
    if hdr.msg_iovlen > MAX_MSG_IOVLEN {
        return Err(EINVAL);
    }
    if hdr.msg_namelen > 0
        && !crate::process::access_ok_read(hdr.msg_name as u64, hdr.msg_namelen as u64)
    {
        return Err(EFAULT);
    }
    if hdr.msg_controllen > 0
        && !crate::process::access_ok_read(hdr.msg_control as u64, hdr.msg_controllen as u64)
    {
        return Err(EFAULT);
    }
    if hdr.msg_iovlen > 0 {
        let iov_bytes = (hdr.msg_iovlen as u64) * (core::mem::size_of::<iovec>() as u64);
        if !crate::process::access_ok_read(hdr.msg_iov as u64, iov_bytes) {
            return Err(EFAULT);
        }
    }
    let mut total_len = 0usize;
    for i in 0..hdr.msg_iovlen {
        let iov = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(hdr.msg_iov.add(i))
        };
        if iov.iov_len > 0 {
            if !crate::process::access_ok_read(iov.iov_base as u64, iov.iov_len as u64) {
                return Err(EFAULT);
            }
            let Some(next) = total_len.checked_add(iov.iov_len) else {
                return Err(EINVAL);
            };
            total_len = next;
        }
    }
    Ok((hdr, total_len))
}

unsafe fn validate_recvmsg_hdr(msg: *mut u8) -> Result<(msghdr, usize), i32> {
    if !crate::process::access_ok_write(msg as u64, core::mem::size_of::<msghdr>() as u64) {
        return Err(EFAULT);
    }
    let hdr = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::read_unaligned(msg as *const msghdr)
    };
    if hdr.msg_iovlen > MAX_MSG_IOVLEN {
        return Err(EINVAL);
    }
    if hdr.msg_namelen > 0
        && !crate::process::access_ok_write(hdr.msg_name as u64, hdr.msg_namelen as u64)
    {
        return Err(EFAULT);
    }
    if hdr.msg_controllen > 0
        && !crate::process::access_ok_write(hdr.msg_control as u64, hdr.msg_controllen as u64)
    {
        return Err(EFAULT);
    }
    if hdr.msg_iovlen > 0 {
        let iov_bytes = (hdr.msg_iovlen as u64) * (core::mem::size_of::<iovec>() as u64);
        if !crate::process::access_ok_read(hdr.msg_iov as u64, iov_bytes) {
            return Err(EFAULT);
        }
    }
    let mut total_cap = 0usize;
    for i in 0..hdr.msg_iovlen {
        let iov = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(hdr.msg_iov.add(i))
        };
        if iov.iov_len > 0 {
            if !crate::process::access_ok_write(iov.iov_base as u64, iov.iov_len as u64) {
                return Err(EFAULT);
            }
            let Some(next) = total_cap.checked_add(iov.iov_len) else {
                return Err(EINVAL);
            };
            total_cap = next;
        }
    }
    Ok((hdr, total_cap))
}

/// Sends a scatter/gather message (`msghdr`) with optional `SCM_RIGHTS` control fds.
///
/// # Safety
/// `msg` and its nested `iovec`/control buffers are validated via `validate_sendmsg_hdr`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sendmsg(sockfd: i32, msg: *const u8, flags: i32) -> isize {
    if crate::is_serial_verbose() {
        static mut SENDMSG_COUNT: u64 = 0;
        SENDMSG_COUNT += 1;
        if SENDMSG_COUNT <= 20 {
            crate::serial_log(b"[IPC] sendmsg\r\n");
        }
    }
    *crate::__errno_location() = 0;
    let (hdr, total_len) = match validate_sendmsg_hdr(msg) {
        Ok(v) => v,
        Err(e) => return set_errno_ret(e) as isize,
    };
    sendmsg_validated(sockfd, &hdr, total_len, flags)
}

unsafe fn sendmsg_validated(sockfd: i32, hdr: &msghdr, total_len: usize, flags: i32) -> isize {
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        if !vnet_is_active(sockfd) {
            return set_errno_ret(EBADF) as isize;
        }
        if total_len == 0 {
            return 0;
        }
        let mut total = 0usize;
        for i in 0..hdr.msg_iovlen {
            let iov = {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::read_unaligned(hdr.msg_iov.add(i))
            };
            if iov.iov_len > 0 {
                let res = vnet_send(sockfd, iov.iov_base, iov.iov_len);
                if res > 0 {
                    total += res as usize;
                }
            }
        }
        return total as isize;
    }
    if !is_unix_slot_allocated(sockfd) {
        return set_errno_ret(EBADF) as isize;
    }
    let peer_fd = resolve_unix_peer_fd(sockfd);
    if !is_unix_slot_allocated(peer_fd) {
        return set_errno_ret(EPIPE) as isize;
    }
    let src_idx = (sockfd - SOCKET_BASE) as usize;
    let peer_idx = (peer_fd - SOCKET_BASE) as usize;

    // Validate optional SCM_RIGHTS ancillary header & verify EVERY passed FD is genuinely open.
    let mut parsed_fds = [0i32; MAX_CMSG_FDS];
    let mut parsed_fd_count = 0usize;
    if hdr.msg_controllen > 0 {
        if hdr.msg_controllen < CMSG_HDR_SIZE {
            return set_errno_ret(EINVAL) as isize;
        }
        let (raw_cmsg_len, cmsg_level, cmsg_type) = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            (
                core::ptr::read_unaligned(hdr.msg_control as *const usize),
                core::ptr::read_unaligned(hdr.msg_control.add(8) as *const i32),
                core::ptr::read_unaligned(hdr.msg_control.add(12) as *const i32),
            )
        };
        if raw_cmsg_len < CMSG_HDR_SIZE || raw_cmsg_len > hdr.msg_controllen {
            return set_errno_ret(EINVAL) as isize;
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let payload_bytes = raw_cmsg_len - CMSG_HDR_SIZE;
            if (payload_bytes & 3) != 0 {
                return set_errno_ret(EINVAL) as isize;
            }
            let num_fds = payload_bytes / 4;
            if num_fds > MAX_CMSG_FDS {
                return set_errno_ret(EINVAL) as isize;
            }
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                let fd_ptr = hdr.msg_control.add(CMSG_HDR_SIZE) as *const i32;
                for (i, dst) in parsed_fds.iter_mut().take(num_fds).enumerate() {
                    *dst = core::ptr::read_unaligned(fd_ptr.add(i));
                }
            }
            for &passed in parsed_fds.iter().take(num_fds) {
                if !is_valid_scm_rights_fd(passed) {
                    return set_errno_ret(EBADF) as isize;
                }
            }
            parsed_fd_count = num_fds;
        }
    }
    if total_len == 0 && parsed_fd_count == 0 {
        return 0;
    }

    // Enforce per-socket `SO_SNDBUF` byte ceiling and node cap against queue exhaustion.
    let sndbuf_cap = {
        let _lock = UnixQueueGuard::acquire();
        UNIX_SO_SNDBUF[src_idx].clamp(MIN_UNIX_SO_SNDBUF, MAX_UNIX_SO_SNDBUF)
    };
    if total_len > sndbuf_cap {
        let err = if UNIX_IS_DGRAM[src_idx] {
            crate::errno_impl::EMSGSIZE
        } else {
            EAGAIN
        };
        return set_errno_ret(err) as isize;
    }
    let nonblock = (flags & MSG_DONTWAIT) != 0 || is_unix_socket_nonblocking(sockfd);
    loop {
        let has_room = {
            let _lock = UnixQueueGuard::acquire();
            let q = &QUEUES[peer_idx];
            let eff_limit = UNIX_SO_SNDBUF[src_idx].clamp(MIN_UNIX_SO_SNDBUF, MAX_UNIX_SO_SNDBUF);
            q.queued_nodes < MAX_UNIX_QUEUE_NODES
                && q.queued_bytes.saturating_add(total_len) <= eff_limit
        };
        if has_room {
            break;
        }
        if unix_peer_closed(sockfd) || !is_unix_slot_allocated(peer_fd) {
            return set_errno_ret(EPIPE) as isize;
        }
        if nonblock {
            return set_errno_ret(EAGAIN) as isize;
        }
        crate::pthread::block_channel(UNIX_TX_WAKE_TAG | (peer_fd as u64));
    }

    let node_ptr = crate::memory::malloc(core::mem::size_of::<PacketNode>()) as *mut PacketNode;
    if node_ptr.is_null() {
        return set_errno_ret(ENOMEM) as isize;
    }
    let payload_ptr = if total_len > 0 {
        let data = crate::memory::malloc(total_len);
        if data.is_null() {
            crate::memory::free(node_ptr as *mut u8);
            return set_errno_ret(ENOMEM) as isize;
        }
        let mut offset = 0usize;
        let _smap = crate::process::SmapUserAccessGuard::enter();
        for i in 0..hdr.msg_iovlen {
            let iov = core::ptr::read_unaligned(hdr.msg_iov.add(i));
            if iov.iov_len > 0 {
                core::ptr::copy_nonoverlapping(iov.iov_base, data.add(offset), iov.iov_len);
                offset += iov.iov_len;
            }
        }
        data
    } else {
        core::ptr::null_mut()
    };

    core::ptr::write(
        node_ptr,
        PacketNode {
            next: core::ptr::null_mut(),
            offset: 0,
            len: total_len,
            data: payload_ptr,
            cmsg_fds: parsed_fds,
            cmsg_count: parsed_fd_count,
        },
    );

    let enqueued = {
        let _lock = UnixQueueGuard::acquire();
        let eff_limit = UNIX_SO_SNDBUF[src_idx].clamp(MIN_UNIX_SO_SNDBUF, MAX_UNIX_SO_SNDBUF);
        let q = &mut QUEUES[peer_idx];
        if q.queued_nodes >= MAX_UNIX_QUEUE_NODES
            || q.queued_bytes.saturating_add(total_len) > eff_limit
        {
            false
        } else {
            if q.tail.is_null() {
                q.head = node_ptr;
                q.tail = node_ptr;
            } else {
                (*q.tail).next = node_ptr;
                q.tail = node_ptr;
            }
            q.queued_bytes = q.queued_bytes.saturating_add(total_len);
            q.queued_nodes += 1;
            true
        }
    };
    if !enqueued {
        if !payload_ptr.is_null() {
            crate::memory::free(payload_ptr);
        }
        crate::memory::free(node_ptr as *mut u8);
        return set_errno_ret(EAGAIN) as isize;
    }
    crate::pthread::wake_channel(peer_fd as u64);

    total_len as isize
}

/// Receives a scatter/gather message (`msghdr`) with optional `SCM_RIGHTS` control fds.
///
/// # Safety
/// `msg` and its nested `iovec`/control buffers are validated via `validate_recvmsg_hdr`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn recvmsg(sockfd: i32, msg: *mut u8, flags: i32) -> isize {
    if crate::is_serial_verbose() {
        static mut RECVMSG_COUNT: u64 = 0;
        RECVMSG_COUNT += 1;
        if RECVMSG_COUNT <= 20 {
            crate::serial_log(b"[IPC] recvmsg\r\n");
        }
    }
    *crate::__errno_location() = 0;
    let (mut hdr, total_cap) = match validate_recvmsg_hdr(msg) {
        Ok(v) => v,
        Err(e) => return set_errno_ret(e) as isize,
    };
    let res = recvmsg_validated(sockfd, &mut hdr, total_cap, flags);
    if res >= 0 {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::write_unaligned(msg as *mut msghdr, hdr);
    }
    res
}

unsafe fn recvmsg_validated(sockfd: i32, hdr: &mut msghdr, total_cap: usize, flags: i32) -> isize {
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        if !vnet_is_active(sockfd) {
            return set_errno_ret(EBADF) as isize;
        }
        if total_cap == 0 {
            return 0;
        }
        let mut total = 0usize;
        for i in 0..hdr.msg_iovlen {
            let iov = {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::read_unaligned(hdr.msg_iov.add(i))
            };
            if iov.iov_len > 0 {
                let res = vnet_recv(sockfd, iov.iov_base, iov.iov_len);
                if res > 0 {
                    total += res as usize;
                }
            }
        }
        return total as isize;
    }
    if !is_unix_slot_allocated(sockfd) {
        return set_errno_ret(EBADF) as isize;
    }
    if total_cap == 0 && hdr.msg_controllen < CMSG_HDR_SIZE {
        hdr.msg_controllen = 0;
        return 0;
    }
    hdr.msg_flags &= !(MSG_CTRUNC | MSG_TRUNC);
    let slot_idx = (sockfd - SOCKET_BASE) as usize;
    let is_peek = (flags & MSG_PEEK) != 0;

    let (copied, cmsg_fds, cmsg_count, truncated_dgram, freed_node) = loop {
        enum PopOutcome {
            Empty,
            Got {
                copied: usize,
                cmsg_fds: [i32; MAX_CMSG_FDS],
                cmsg_count: usize,
                truncated_dgram: bool,
                to_free: *mut PacketNode,
            },
        }
        let outcome = {
            let _lock = UnixQueueGuard::acquire();
            let is_dgram = UNIX_IS_DGRAM[slot_idx];
            let q = &mut QUEUES[slot_idx];
            if q.head.is_null() {
                PopOutcome::Empty
            } else {
                let n = q.head;
                let base_off = (*n).offset;
                let avail = (*n).len.saturating_sub(base_off);
                let mut copied = 0usize;
                {
                    let _smap = crate::process::SmapUserAccessGuard::enter();
                    for i in 0..hdr.msg_iovlen {
                        let iov = core::ptr::read_unaligned(hdr.msg_iov.add(i));
                        if iov.iov_len > 0 && copied < avail {
                            let to_copy = iov.iov_len.min(avail - copied);
                            core::ptr::copy_nonoverlapping(
                                (*n).data.add(base_off + copied),
                                iov.iov_base,
                                to_copy,
                            );
                            copied += to_copy;
                        }
                    }
                }
                let cmsg_fds = (*n).cmsg_fds;
                let cmsg_count = (*n).cmsg_count;
                let has_unread_tail = copied < avail;
                let truncated_dgram = is_dgram && has_unread_tail;

                let to_free = if is_peek {
                    core::ptr::null_mut()
                } else if !is_dgram && has_unread_tail {
                    // Preserve unread stream bytes at queue head for subsequent `recv`/`recvmsg`.
                    (*n).offset = base_off + copied;
                    (*n).cmsg_count = 0;
                    q.queued_bytes = q.queued_bytes.saturating_sub(copied);
                    core::ptr::null_mut()
                } else {
                    q.head = (*n).next;
                    if q.head.is_null() {
                        q.tail = core::ptr::null_mut();
                    }
                    (*n).next = core::ptr::null_mut();
                    q.queued_bytes = q.queued_bytes.saturating_sub(avail);
                    q.queued_nodes = q.queued_nodes.saturating_sub(1);
                    n
                };
                PopOutcome::Got {
                    copied,
                    cmsg_fds,
                    cmsg_count,
                    truncated_dgram,
                    to_free,
                }
            }
        };
        match outcome {
            PopOutcome::Got {
                copied,
                cmsg_fds,
                cmsg_count,
                truncated_dgram,
                to_free,
            } => break (copied, cmsg_fds, cmsg_count, truncated_dgram, to_free),
            PopOutcome::Empty => {
                if unix_peer_closed(sockfd) {
                    hdr.msg_controllen = 0;
                    return 0;
                }
                if (flags & MSG_DONTWAIT) != 0 || is_unix_socket_nonblocking(sockfd) {
                    return set_errno_ret(EAGAIN) as isize;
                }
                crate::pthread::block_channel(sockfd as u64);
            }
        }
    };

    if truncated_dgram {
        hdr.msg_flags |= MSG_TRUNC;
    }
    if cmsg_count > 0 {
        if !hdr.msg_control.is_null() && hdr.msg_controllen >= CMSG_HDR_SIZE {
            let max_fds = (hdr.msg_controllen - CMSG_HDR_SIZE) / 4;
            let delivered = cmsg_count.min(max_fds);
            let cmsg_len = CMSG_HDR_SIZE + delivered * 4;
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::write_unaligned(hdr.msg_control as *mut usize, cmsg_len);
                core::ptr::write_unaligned(hdr.msg_control.add(8) as *mut i32, SOL_SOCKET);
                core::ptr::write_unaligned(hdr.msg_control.add(12) as *mut i32, SCM_RIGHTS);
                let fd_ptr = hdr.msg_control.add(CMSG_HDR_SIZE) as *mut i32;
                for (i, &fd_val) in cmsg_fds.iter().take(delivered).enumerate() {
                    core::ptr::write_unaligned(fd_ptr.add(i), fd_val);
                }
            }
            if delivered < cmsg_count {
                hdr.msg_flags |= MSG_CTRUNC;
            }
            hdr.msg_controllen = cmsg_len;
        } else {
            hdr.msg_flags |= MSG_CTRUNC;
            hdr.msg_controllen = 0;
        }
    } else {
        hdr.msg_controllen = 0;
    }

    if !freed_node.is_null() {
        if !(*freed_node).data.is_null() {
            crate::memory::free((*freed_node).data);
        }
        crate::memory::free(freed_node as *mut u8);
    }
    if !is_peek && (copied > 0 || !freed_node.is_null()) {
        crate::pthread::wake_channel(UNIX_TX_WAKE_TAG | (sockfd as u64));
    }

    copied as isize
}

/// Sends `buf[0..len]` on `sockfd`.
///
/// # Safety
/// `buf` must be readable for `len` bytes when `len > 0` (`access_ok_read`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn send(sockfd: i32, buf: *const u8, len: usize, _flags: i32) -> isize {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if len > 0 && !crate::process::access_ok_read(buf as u64, len as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    if is_inet_loopback_fd(sockfd) {
        return inet_loopback_send(sockfd, buf, len);
    }
    if is_kernel_fd(sockfd) {
        let res = kernel_tcp_send(sockfd, buf, len);
        if res < 0 {
            *crate::__errno_location() = (-res) as i32;
            return -1;
        }
        return res;
    }
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        return vnet_send(sockfd, buf, len);
    }
    let iov = iovec {
        iov_base: buf as *mut u8,
        iov_len: len,
    };
    let hdr = msghdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        _pad1: 0,
        msg_iov: &iov,
        msg_iovlen: 1,
        msg_control: core::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        _pad2: 0,
    };
    sendmsg_validated(sockfd, &hdr, len, _flags)
}

/// Sends `buf[0..len]` to optional `dest_addr` (`UDP` or connected stream fallback).
///
/// # Safety
/// `buf` and `dest_addr` are validated via `access_ok_read`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sendto(
    sockfd: i32,
    buf: *const u8,
    len: usize,
    flags: i32,
    dest_addr: *const u8,
    addrlen: u32,
) -> isize {
    if !dest_addr.is_null()
        && addrlen > 0
        && !crate::process::access_ok_read(dest_addr as u64, addrlen as u64)
    {
        return set_errno_ret(EFAULT) as isize;
    }
    if is_kernel_fd(sockfd) && !dest_addr.is_null() && !kernel_is_connected(sockfd) {
        return kernel_udp_sendto(sockfd, buf, len, dest_addr, addrlen);
    }
    send(sockfd, buf, len, flags)
}

/// Receives up to `len` bytes into `buf` from `sockfd`.
///
/// # Safety
/// `buf` must be writable for `len` bytes when `len > 0` (`access_ok_write`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn recv(sockfd: i32, buf: *mut u8, len: usize, _flags: i32) -> isize {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if len > 0 && !crate::process::access_ok_write(buf as u64, len as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    if is_inet_loopback_fd(sockfd) {
        return inet_loopback_recv(sockfd, buf, len, _flags);
    }
    if is_kernel_fd(sockfd) {
        let res = kernel_tcp_recv(sockfd, buf, len);
        if res < 0 {
            *crate::__errno_location() = (-res) as i32;
            return -1;
        }
        return res;
    }
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        return vnet_recv(sockfd, buf, len);
    }
    let iov = iovec {
        iov_base: buf,
        iov_len: len,
    };
    let mut hdr = msghdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        _pad1: 0,
        msg_iov: &iov,
        msg_iovlen: 1,
        msg_control: core::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        _pad2: 0,
    };
    recvmsg_validated(sockfd, &mut hdr, len, _flags)
}

/// Receives up to `len` bytes from `sockfd` and populates `src_addr` when non-null.
///
/// # Safety
/// `buf`, `src_addr`, and `addrlen` are validated via `access_ok_write`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn recvfrom(
    sockfd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
    src_addr: *mut u8,
    addrlen: *mut u32,
) -> isize {
    if let Err(e) = validate_optional_sockaddr_out(src_addr, addrlen) {
        return set_errno_ret(e) as isize;
    }
    let got = recv(sockfd, buf, len, flags);
    if got >= 0 && !src_addr.is_null() && !addrlen.is_null() {
        if is_kernel_fd(sockfd) {
            let (ip, port) = kernel_socket_peer_addr(sockfd);
            write_sockaddr_in(src_addr, addrlen, ip, port);
        } else if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
            write_sockaddr_in(src_addr, addrlen, [10, 0, 2, 2], 80);
        }
    }
    got
}

/// # Safety
/// Safe C-ABI `shutdown` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn shutdown(_sockfd: i32, _how: i32) -> i32 {
    0
}

/// # Safety
/// `optval`, when `optlen > 0`, is validated via `access_ok_read`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setsockopt(
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: u32,
) -> i32 {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF);
    }
    if optlen > 0 && !crate::process::access_ok_read(optval as u64, optlen as u64) {
        return set_errno_ret(EFAULT);
    }
    if level == SOL_SOCKET && optname == SO_SNDBUF && is_unix_slot_allocated(sockfd) {
        if optlen < 4 || optval.is_null() {
            return set_errno_ret(EINVAL);
        }
        let raw_val = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(optval as *const i32)
        };
        let clamped = (raw_val.max(0) as usize).clamp(MIN_UNIX_SO_SNDBUF, MAX_UNIX_SO_SNDBUF);
        let _lock = UnixQueueGuard::acquire();
        UNIX_SO_SNDBUF[(sockfd - SOCKET_BASE) as usize] = clamped;
    }
    0
}

/// # Safety
/// `optval` and `optlen` are validated via `validate_required_out_buf_with_len`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getsockopt(
    sockfd: i32,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut u32,
) -> i32 {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF);
    }
    let cap = match validate_required_out_buf_with_len(optval, optlen) {
        Ok(c) => c,
        Err(e) => return set_errno_ret(e),
    };
    let buf_opt_val: i32 = if level == SOL_SOCKET && (optname == SO_SNDBUF || optname == SO_RCVBUF)
    {
        if is_unix_slot_allocated(sockfd) {
            let _lock = UnixQueueGuard::acquire();
            UNIX_SO_SNDBUF[(sockfd - SOCKET_BASE) as usize] as i32
        } else {
            DEFAULT_UNIX_SO_SNDBUF as i32
        }
    } else {
        0
    };
    let _smap = crate::process::SmapUserAccessGuard::enter();
    if cap >= 4 {
        core::ptr::write_unaligned(optval as *mut i32, buf_opt_val);
        *optlen = 4;
    } else if cap > 0 {
        core::ptr::copy_nonoverlapping(
            &buf_opt_val as *const i32 as *const u8,
            optval,
            cap as usize,
        );
        *optlen = cap;
    }
    0
}
