//! POSIX `bind`, `listen`, `accept`, `accept4`, and `AF_INET` / `AF_UNIX` server & loopback routing.

use super::*;

pub const SOCK_NONBLOCK: i32 = 0x800;
pub const SOCK_CLOEXEC: i32 = 0x80000;
const AF_UNIX_FAMILY: u16 = 1;
const AF_INET_FAMILY: u16 = 2;

const MAX_UNIX_LISTENERS: usize = 32;
const MAX_ACCEPT_BACKLOG: usize = 16;
const MAX_SUN_PATH_LEN: usize = 108;

#[repr(C)]
pub struct sockaddr_un {
    pub sun_family: u16,
    pub sun_path: [u8; MAX_SUN_PATH_LEN],
}

#[derive(Copy, Clone)]
struct InetAcceptItem {
    server_fd: i32,
    peer_ip: [u8; 4],
    peer_port: u16,
}

const EMPTY_INET_ACCEPT: InetAcceptItem = InetAcceptItem {
    server_fd: -1,
    peer_ip: [0; 4],
    peer_port: 0,
};

#[derive(Copy, Clone)]
struct InetListenQueue {
    items: [InetAcceptItem; MAX_ACCEPT_BACKLOG],
    head: usize,
    tail: usize,
    count: usize,
}

const EMPTY_INET_QUEUE: InetListenQueue = InetListenQueue {
    items: [EMPTY_INET_ACCEPT; MAX_ACCEPT_BACKLOG],
    head: 0,
    tail: 0,
    count: 0,
};

#[derive(Copy, Clone)]
struct UnixListenerEntry {
    active: bool,
    listening: bool,
    fd: i32,
    path: [u8; MAX_SUN_PATH_LEN],
    path_len: usize,
    accept_fds: [i32; MAX_ACCEPT_BACKLOG],
    head: usize,
    tail: usize,
    count: usize,
}

const EMPTY_UNIX_LISTENER: UnixListenerEntry = UnixListenerEntry {
    active: false,
    listening: false,
    fd: -1,
    path: [0; MAX_SUN_PATH_LEN],
    path_len: 0,
    accept_fds: [-1; MAX_ACCEPT_BACKLOG],
    head: 0,
    tail: 0,
    count: 0,
};

pub(crate) static mut SOCKET_LOCAL_IPS: [[u8; 4]; KERN_MAX_SOCKETS] = [[0; 4]; KERN_MAX_SOCKETS];
static mut INET_LOOPBACK_PEER: [i32; KERN_MAX_SOCKETS] = [-1; KERN_MAX_SOCKETS];
static mut INET_ACCEPT_QUEUES: [InetListenQueue; KERN_MAX_SOCKETS] =
    [EMPTY_INET_QUEUE; KERN_MAX_SOCKETS];
static mut NEXT_INET_EPHEM_PORT: u16 = 49_152;

static mut UNIX_PEER_FD: [i32; MAX_SOCKETS] = [-1; MAX_SOCKETS];
static mut UNIX_PEER_CLOSED: [bool; MAX_SOCKETS] = [false; MAX_SOCKETS];
static mut UNIX_NONBLOCK: [bool; MAX_SOCKETS] = [false; MAX_SOCKETS];
static mut UNIX_LISTENERS: [UnixListenerEntry; MAX_UNIX_LISTENERS] =
    [EMPTY_UNIX_LISTENER; MAX_UNIX_LISTENERS];

#[inline]
pub(crate) fn is_unix_fd(fd: i32) -> bool {
    fd >= SOCKET_BASE && fd < SOCKET_BASE + (MAX_SOCKETS as i32)
}

pub(crate) unsafe fn set_unix_socket_nonblocking(fd: i32, nonblocking: bool) {
    if is_unix_fd(fd) {
        UNIX_NONBLOCK[(fd - SOCKET_BASE) as usize] = nonblocking;
    }
}

pub(crate) unsafe fn is_unix_socket_nonblocking(fd: i32) -> bool {
    is_unix_fd(fd) && UNIX_NONBLOCK[(fd - SOCKET_BASE) as usize]
}

pub(crate) unsafe fn register_socketpair_peers(fd1: i32, fd2: i32) {
    if is_unix_fd(fd1) && is_unix_fd(fd2) {
        let i1 = (fd1 - SOCKET_BASE) as usize;
        let i2 = (fd2 - SOCKET_BASE) as usize;
        UNIX_PEER_FD[i1] = fd2;
        UNIX_PEER_FD[i2] = fd1;
        UNIX_PEER_CLOSED[i1] = false;
        UNIX_PEER_CLOSED[i2] = false;
        UNIX_NONBLOCK[i1] = false;
        UNIX_NONBLOCK[i2] = false;
    }
}

pub(super) unsafe fn reset_unix_slot_metadata(fd: i32) {
    if is_unix_fd(fd) {
        let idx = (fd - SOCKET_BASE) as usize;
        UNIX_PEER_FD[idx] = -1;
        UNIX_PEER_CLOSED[idx] = false;
        UNIX_NONBLOCK[idx] = false;
    }
}

pub(crate) unsafe fn resolve_unix_peer_fd(sockfd: i32) -> i32 {
    if !is_unix_fd(sockfd) {
        return -1;
    }
    let idx = (sockfd - SOCKET_BASE) as usize;
    let explicit = UNIX_PEER_FD[idx];
    if is_unix_fd(explicit) {
        explicit
    } else {
        -1
    }
}

pub(crate) unsafe fn unix_peer_closed(sockfd: i32) -> bool {
    is_unix_fd(sockfd) && UNIX_PEER_CLOSED[(sockfd - SOCKET_BASE) as usize]
}

pub(crate) unsafe fn unix_close_socket(fd: i32) {
    if !is_unix_fd(fd) {
        return;
    }
    for entry in crate::static_mut(&raw mut UNIX_LISTENERS).iter_mut() {
        if entry.active && entry.fd == fd {
            for &queued_fd in &entry.accept_fds {
                if is_unix_fd(queued_fd) {
                    super::net_posix::drain_and_release_unix_slot(queued_fd);
                }
            }
            *entry = EMPTY_UNIX_LISTENER;
        }
    }
    let idx = (fd - SOCKET_BASE) as usize;
    let peer = UNIX_PEER_FD[idx];
    UNIX_PEER_FD[idx] = -1;
    UNIX_PEER_CLOSED[idx] = false;
    UNIX_NONBLOCK[idx] = false;
    super::net_posix::drain_and_release_unix_slot(fd);
    if is_unix_fd(peer) {
        let p_idx = (peer - SOCKET_BASE) as usize;
        UNIX_PEER_CLOSED[p_idx] = true;
        UNIX_PEER_FD[p_idx] = -1;
        crate::pthread::wake_channel(peer as u64);
    }
}

unsafe fn extract_unix_path(
    addr: *const u8,
    addrlen: u32,
) -> Result<([u8; MAX_SUN_PATH_LEN], usize), i32> {
    if addr.is_null() {
        return Err(EFAULT);
    }
    if addrlen < 2 {
        return Err(EINVAL);
    }
    let max_bytes = ((addrlen as usize) - 2).min(MAX_SUN_PATH_LEN);
    if max_bytes == 0 {
        return Err(EINVAL);
    }
    let mut raw_buf = [0u8; MAX_SUN_PATH_LEN];
    let family = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        let fam = core::ptr::read_unaligned(addr as *const u16);
        core::ptr::copy_nonoverlapping(addr.add(2), raw_buf.as_mut_ptr(), max_bytes);
        fam
    };
    if family != AF_UNIX_FAMILY {
        return Err(EAFNOSUPPORT);
    }
    let mut out = [0u8; MAX_SUN_PATH_LEN];
    let raw = &raw_buf[..max_bytes];
    let len = if raw[0] == 0 {
        // Linux abstract socket namespace: preserve leading NUL + identifier bytes
        match raw[1..].iter().position(|&b| b == 0) {
            Some(p) => p + 1,
            None => max_bytes,
        }
    } else {
        match raw.iter().position(|&b| b == 0) {
            Some(p) => p,
            None => max_bytes,
        }
    };
    if len == 0 {
        return Err(EINVAL);
    }
    out[..len].copy_from_slice(&raw[..len]);
    Ok((out, len))
}

unsafe fn write_sockaddr_un(addr: *mut u8, addrlen: *mut u32, path: &[u8]) {
    if addr.is_null() || addrlen.is_null() {
        return;
    }
    let _smap = crate::process::SmapUserAccessGuard::enter();
    let avail = *addrlen as usize;
    let needed = (2 + path.len() + 1).min(2 + MAX_SUN_PATH_LEN);
    if avail >= 2 {
        core::ptr::write_unaligned(addr as *mut u16, AF_UNIX_FAMILY);
        let copy_n = path
            .len()
            .min(avail.saturating_sub(2))
            .min(MAX_SUN_PATH_LEN);
        if copy_n > 0 {
            core::ptr::copy_nonoverlapping(path.as_ptr(), addr.add(2), copy_n);
        }
        if 2 + copy_n < avail {
            *addr.add(2 + copy_n) = 0;
        }
    }
    *addrlen = needed as u32;
}

unsafe fn pick_inet_ephemeral_port() -> u16 {
    for _ in 0..16_384u16 {
        let port = NEXT_INET_EPHEM_PORT;
        NEXT_INET_EPHEM_PORT = if NEXT_INET_EPHEM_PORT >= 65_534 {
            49_152
        } else {
            NEXT_INET_EPHEM_PORT + 1
        };
        let mut used = false;
        let sk_count = kern_read_u32(MEM_SOCKET_COUNT).min(KERN_MAX_SOCKETS as u32) as usize;
        for i in 0..sk_count {
            let base = MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE;
            if kern_read_u32(base) != 0 && kern_read_u32(base + 8) as u16 == port {
                used = true;
                break;
            }
        }
        if !used {
            return port;
        }
    }
    49_152
}

pub(crate) unsafe fn reset_inet_slot_listen_state(idx: usize) {
    if idx < KERN_MAX_SOCKETS {
        SOCKET_LOCAL_IPS[idx] = [0; 4];
        INET_LOOPBACK_PEER[idx] = -1;
        INET_ACCEPT_QUEUES[idx] = EMPTY_INET_QUEUE;
    }
}

pub(crate) unsafe fn is_inet_loopback_fd(fd: i32) -> bool {
    is_kernel_fd(fd) && INET_LOOPBACK_PEER[(fd - KERNEL_FD_BASE) as usize] >= KERNEL_FD_BASE
}

pub(crate) unsafe fn inet_loopback_on_close(fd: i32) {
    if !is_kernel_fd(fd) {
        return;
    }
    let idx = (fd - KERNEL_FD_BASE) as usize;
    let peer_fd = INET_LOOPBACK_PEER[idx];
    INET_LOOPBACK_PEER[idx] = -1;
    INET_ACCEPT_QUEUES[idx] = EMPTY_INET_QUEUE;
    SOCKET_LOCAL_IPS[idx] = [0; 4];
    if is_kernel_fd(peer_fd) {
        let peer_idx = (peer_fd - KERNEL_FD_BASE) as usize;
        SOCKET_FIN_RECEIVED[peer_idx] = true;
        INET_LOOPBACK_PEER[peer_idx] = -1;
        crate::pthread::wake_channel(peer_fd as u64);
    }
}

pub(crate) unsafe fn inet_try_loopback_connect(
    client_fd: i32,
    dest_ip: [u8; 4],
    port: u16,
) -> Option<i32> {
    let is_local_ip = dest_ip[0] == 127 || dest_ip == [0, 0, 0, 0] || dest_ip == OUR_IP;
    if !is_local_ip || !is_kernel_fd(client_fd) {
        return None;
    }

    let sk_count = kern_read_u32(MEM_SOCKET_COUNT).min(KERN_MAX_SOCKETS as u32) as usize;
    let mut listener_idx: Option<usize> = None;
    for (i, &bind_ip) in SOCKET_LOCAL_IPS[..sk_count].iter().enumerate() {
        let base = MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE;
        let state = kern_read_u32(base);
        let bound_port = kern_read_u32(base + 8) as u16;
        if state == SOCK_STATE_LISTEN
            && bound_port == port
            && (bind_ip == [0, 0, 0, 0] || bind_ip == dest_ip || dest_ip[0] == 127)
        {
            listener_idx = Some(i);
            break;
        }
    }

    let Some(l_idx) = listener_idx else {
        if dest_ip[0] == 127 || dest_ip == [0, 0, 0, 0] {
            return Some(set_errno_ret(ECONNREFUSED));
        }
        return None;
    };

    if INET_ACCEPT_QUEUES[l_idx].count >= MAX_ACCEPT_BACKLOG {
        return Some(set_errno_ret(EAGAIN));
    }

    let server_fd = kernel_socket_alloc(2);
    if server_fd < 0 {
        return Some(set_errno_ret(EMFILE));
    }

    let c_idx = (client_fd - KERNEL_FD_BASE) as usize;
    let s_idx = (server_fd - KERNEL_FD_BASE) as usize;
    let c_base = MEM_SOCKET_TABLE + c_idx * KERN_SOCKET_ENTRY_SIZE;
    let s_base = MEM_SOCKET_TABLE + s_idx * KERN_SOCKET_ENTRY_SIZE;

    let mut client_port = kern_read_u32(c_base + 8) as u16;
    if client_port == 0 {
        client_port = pick_inet_ephemeral_port();
        kern_write_u32(c_base + 8, u32::from(client_port));
    }
    let local_ip = if dest_ip == [0, 0, 0, 0] {
        [127, 0, 0, 1]
    } else {
        dest_ip
    };

    SOCKET_LOCAL_IPS[c_idx] = local_ip;
    SOCKET_PEER_IPS[c_idx] = local_ip;
    kern_write_u32(c_base, SOCK_STATE_ESTABLISHED);
    let c_conn = MEM_SOCKET_CONN_STATE + c_idx * KERN_SOCKET_CONN_SIZE;
    kern_write_u32(c_conn, 4);
    kern_write_u32(c_conn + 12, u32::from(port));

    SOCKET_LOCAL_IPS[s_idx] = local_ip;
    SOCKET_PEER_IPS[s_idx] = local_ip;
    kern_write_u32(s_base, SOCK_STATE_ESTABLISHED);
    kern_write_u32(s_base + 8, u32::from(port));
    let s_conn = MEM_SOCKET_CONN_STATE + s_idx * KERN_SOCKET_CONN_SIZE;
    kern_write_u32(s_conn, 4);
    kern_write_u32(s_conn + 12, u32::from(client_port));

    INET_LOOPBACK_PEER[c_idx] = server_fd;
    INET_LOOPBACK_PEER[s_idx] = client_fd;

    let q = &mut INET_ACCEPT_QUEUES[l_idx];
    q.items[q.tail] = InetAcceptItem {
        server_fd,
        peer_ip: local_ip,
        peer_port: client_port,
    };
    q.tail = (q.tail + 1) % MAX_ACCEPT_BACKLOG;
    q.count += 1;

    crate::pthread::wake_channel((KERNEL_FD_BASE + l_idx as i32) as u64);
    Some(0)
}

pub(crate) unsafe fn inet_loopback_send(sockfd: i32, buf: *const u8, len: usize) -> isize {
    let idx = (sockfd - KERNEL_FD_BASE) as usize;
    let peer_fd = INET_LOOPBACK_PEER[idx];
    if !is_kernel_fd(peer_fd) {
        return set_errno_ret(EPIPE) as isize;
    }
    if len == 0 {
        return 0;
    }
    if !crate::process::access_ok_read(buf as u64, len as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    let peer_idx = (peer_fd - KERNEL_FD_BASE) as usize;
    let head = SOCKET_RX_HEADS[peer_idx];
    let cur_len = SOCKET_RX_LENS[peer_idx];
    if head > 0 && head == cur_len {
        SOCKET_RX_HEADS[peer_idx] = 0;
        SOCKET_RX_LENS[peer_idx] = 0;
    }
    let write_pos = SOCKET_RX_LENS[peer_idx];
    let space = KERN_SOCKET_RX_BUF_SIZE.saturating_sub(write_pos);
    if space == 0 {
        return set_errno_ret(EAGAIN) as isize;
    }
    let n = len.min(space);
    {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping(
            buf,
            SOCKET_RX_BUFS[peer_idx].as_mut_ptr().add(write_pos),
            n,
        );
    }
    SOCKET_RX_LENS[peer_idx] = write_pos + n;
    kern_write_u32(
        MEM_SOCKET_RX_LEN + peer_idx * 4,
        (SOCKET_RX_LENS[peer_idx] - SOCKET_RX_HEADS[peer_idx]) as u32,
    );
    crate::pthread::wake_channel(peer_fd as u64);
    n as isize
}

pub(crate) unsafe fn inet_loopback_recv(
    sockfd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
) -> isize {
    if len == 0 {
        return 0;
    }
    if !crate::process::access_ok_write(buf as u64, len as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    let idx = (sockfd - KERNEL_FD_BASE) as usize;
    loop {
        let head = SOCKET_RX_HEADS[idx];
        let total = SOCKET_RX_LENS[idx];
        if total > head {
            let avail = total - head;
            let n = len.min(avail);
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::copy_nonoverlapping(SOCKET_RX_BUFS[idx].as_ptr().add(head), buf, n);
            }
            let next_head = head + n;
            if next_head >= total {
                SOCKET_RX_HEADS[idx] = 0;
                SOCKET_RX_LENS[idx] = 0;
            } else {
                SOCKET_RX_HEADS[idx] = next_head;
            }
            kern_write_u32(
                MEM_SOCKET_RX_LEN + idx * 4,
                (SOCKET_RX_LENS[idx] - SOCKET_RX_HEADS[idx]) as u32,
            );
            return n as isize;
        }
        if SOCKET_FIN_RECEIVED[idx] || INET_LOOPBACK_PEER[idx] < KERNEL_FD_BASE {
            return 0;
        }
        if (flags & MSG_DONTWAIT) != 0 || SOCKET_NONBLOCKING[idx] {
            return set_errno_ret(EAGAIN) as isize;
        }
        crate::pthread::block_channel(sockfd as u64);
    }
}

pub(crate) unsafe fn unix_connect(sockfd: i32, addr: *const u8, addrlen: u32) -> i32 {
    if !is_unix_fd(sockfd) {
        return set_errno_ret(EBADF);
    }
    let (path, path_len) = match extract_unix_path(addr, addrlen) {
        Ok(v) => v,
        Err(e) => return set_errno_ret(e),
    };

    for entry in crate::static_mut(&raw mut UNIX_LISTENERS).iter_mut() {
        if entry.active
            && entry.listening
            && entry.path_len == path_len
            && entry.path[..path_len] == path[..path_len]
        {
            if entry.count >= MAX_ACCEPT_BACKLOG {
                return set_errno_ret(EAGAIN);
            }
            let Some(server_fd) = super::net_posix::alloc_unix_socket_slot() else {
                return set_errno_ret(EMFILE);
            };
            register_socketpair_peers(sockfd, server_fd);

            entry.accept_fds[entry.tail] = server_fd;
            entry.tail = (entry.tail + 1) % MAX_ACCEPT_BACKLOG;
            entry.count += 1;
            crate::pthread::wake_channel(entry.fd as u64);
            return 0;
        }
    }
    set_errno_ret(ECONNREFUSED)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn bind(sockfd: i32, addr: *const u8, addrlen: u32) -> i32 {
    *crate::__errno_location() = 0;
    if !crate::process::access_ok_read(addr as u64, addrlen as u64) {
        return set_errno_ret(EFAULT);
    }
    if addrlen < 2 {
        return set_errno_ret(EINVAL);
    }

    if is_unix_fd(sockfd) {
        let (path, path_len) = match extract_unix_path(addr, addrlen) {
            Ok(v) => v,
            Err(e) => return set_errno_ret(e),
        };
        for entry in crate::static_ref(&raw const UNIX_LISTENERS).iter() {
            if entry.active
                && entry.fd != sockfd
                && entry.path_len == path_len
                && entry.path[..path_len] == path[..path_len]
            {
                return set_errno_ret(EADDRINUSE);
            }
        }
        for entry in crate::static_mut(&raw mut UNIX_LISTENERS).iter_mut() {
            if entry.active && entry.fd == sockfd {
                entry.path = path;
                entry.path_len = path_len;
                return 0;
            }
        }
        for entry in crate::static_mut(&raw mut UNIX_LISTENERS).iter_mut() {
            if !entry.active {
                *entry = EMPTY_UNIX_LISTENER;
                entry.active = true;
                entry.fd = sockfd;
                entry.path = path;
                entry.path_len = path_len;
                return 0;
            }
        }
        return set_errno_ret(EMFILE);
    }

    if is_kernel_fd(sockfd) {
        if addrlen < 16 {
            return set_errno_ret(EINVAL);
        }
        let sa = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(addr.cast::<sockaddr_in>())
        };
        if sa.sin_family != AF_INET_FAMILY {
            return set_errno_ret(EAFNOSUPPORT);
        }
        let idx = (sockfd - KERNEL_FD_BASE) as usize;
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        if kern_read_u32(sk_base) == 0 {
            return set_errno_ret(EBADF);
        }

        let req_port = u16::from_be(sa.sin_port);
        let assigned_port = if req_port == 0 {
            pick_inet_ephemeral_port()
        } else {
            let sk_count = kern_read_u32(MEM_SOCKET_COUNT).min(KERN_MAX_SOCKETS as u32) as usize;
            for other_idx in 0..sk_count {
                if other_idx == idx {
                    continue;
                }
                let obase = MEM_SOCKET_TABLE + other_idx * KERN_SOCKET_ENTRY_SIZE;
                let ostate = kern_read_u32(obase);
                let oport = kern_read_u32(obase + 8) as u16;
                if ostate == SOCK_STATE_LISTEN && oport == req_port {
                    return set_errno_ret(EADDRINUSE);
                }
            }
            req_port
        };

        let ip = sa.sin_addr;
        SOCKET_LOCAL_IPS[idx] = [
            (ip & 0xFF) as u8,
            ((ip >> 8) & 0xFF) as u8,
            ((ip >> 16) & 0xFF) as u8,
            ((ip >> 24) & 0xFF) as u8,
        ];
        kern_write_u32(sk_base, SOCK_STATE_BOUND);
        kern_write_u32(sk_base + 8, u32::from(assigned_port));
        return 0;
    }

    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        return 0;
    }

    set_errno_ret(EBADF)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn listen(sockfd: i32, _backlog: i32) -> i32 {
    *crate::__errno_location() = 0;
    if is_unix_fd(sockfd) {
        for entry in crate::static_mut(&raw mut UNIX_LISTENERS).iter_mut() {
            if entry.active && entry.fd == sockfd {
                entry.listening = true;
                return 0;
            }
        }
        return set_errno_ret(EINVAL);
    }

    if is_kernel_fd(sockfd) {
        let idx = (sockfd - KERNEL_FD_BASE) as usize;
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        let state = kern_read_u32(sk_base);
        if state == 0 {
            return set_errno_ret(EBADF);
        }
        if kern_read_u32(sk_base + 8) == 0 {
            let ephem = pick_inet_ephemeral_port();
            kern_write_u32(sk_base + 8, u32::from(ephem));
        }
        kern_write_u32(sk_base, SOCK_STATE_LISTEN);
        return 0;
    }

    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        return 0;
    }

    set_errno_ret(EBADF)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn accept(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> i32 {
    accept4(sockfd, addr, addrlen, 0)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn accept4(sockfd: i32, addr: *mut u8, addrlen: *mut u32, flags: i32) -> i32 {
    *crate::__errno_location() = 0;
    if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return set_errno_ret(EINVAL);
    }
    if let Err(e) = validate_optional_sockaddr_out(addr, addrlen) {
        return set_errno_ret(e);
    }

    if is_unix_fd(sockfd) {
        let Some(l_idx) = crate::static_ref(&raw const UNIX_LISTENERS)
            .iter()
            .position(|e| e.active && e.fd == sockfd)
        else {
            return set_errno_ret(EINVAL);
        };
        if !UNIX_LISTENERS[l_idx].listening {
            return set_errno_ret(EINVAL);
        }

        while UNIX_LISTENERS[l_idx].count == 0 {
            if is_unix_socket_nonblocking(sockfd) {
                return set_errno_ret(EAGAIN);
            }
            crate::pthread::block_channel(sockfd as u64);
            if !UNIX_LISTENERS[l_idx].active {
                return set_errno_ret(EBADF);
            }
        }

        let entry = &mut UNIX_LISTENERS[l_idx];
        let conn_fd = entry.accept_fds[entry.head];
        entry.head = (entry.head + 1) % MAX_ACCEPT_BACKLOG;
        entry.count -= 1;

        if (flags & SOCK_NONBLOCK) != 0 {
            set_unix_socket_nonblocking(conn_fd, true);
        }
        let mut path_copy = [0u8; MAX_SUN_PATH_LEN];
        let plen = entry.path_len;
        path_copy[..plen].copy_from_slice(&entry.path[..plen]);
        write_sockaddr_un(addr, addrlen, &path_copy[..plen]);
        return conn_fd;
    }

    if is_kernel_fd(sockfd) {
        let idx = (sockfd - KERNEL_FD_BASE) as usize;
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        if kern_read_u32(sk_base) != SOCK_STATE_LISTEN {
            return set_errno_ret(EINVAL);
        }

        loop {
            if INET_ACCEPT_QUEUES[idx].count > 0 {
                let q = &mut INET_ACCEPT_QUEUES[idx];
                let item = q.items[q.head];
                q.head = (q.head + 1) % MAX_ACCEPT_BACKLOG;
                q.count -= 1;

                if (flags & SOCK_NONBLOCK) != 0 {
                    set_kernel_socket_nonblocking(item.server_fd, true);
                }
                write_sockaddr_pretty(addr, addrlen, item.peer_ip, item.peer_port);
                return item.server_fd;
            }
            if is_kernel_socket_nonblocking(sockfd) {
                return set_errno_ret(EAGAIN);
            }
            crate::pthread::block_channel(sockfd as u64);
            if kern_read_u32(sk_base) != SOCK_STATE_LISTEN {
                return set_errno_ret(EBADF);
            }
        }
    }

    set_errno_ret(EBADF)
}

unsafe fn write_sockaddr_pretty(addr: *mut u8, addrlen: *mut u32, ip: [u8; 4], port: u16) {
    if addr.is_null() || addrlen.is_null() {
        return;
    }
    let _smap = crate::process::SmapUserAccessGuard::enter();
    if *addrlen >= 16 {
        let sa = addr as *mut sockaddr_in;
        (*sa).sin_family = AF_INET_FAMILY;
        (*sa).sin_port = port.to_be();
        (*sa).sin_addr = (ip[0] as u32)
            | ((ip[1] as u32) << 8)
            | ((ip[2] as u32) << 16)
            | ((ip[3] as u32) << 24);
        (*sa).sin_zero = [0; 8];
        *addrlen = 16;
    } else if *addrlen >= 2 {
        *(addr as *mut u16) = AF_INET_FAMILY;
        *addrlen = 16;
    } else {
        *addrlen = 16;
    }
}

pub(crate) unsafe fn lookup_unix_bound_path(
    sockfd: i32,
) -> Option<([u8; MAX_SUN_PATH_LEN], usize)> {
    for entry in crate::static_ref(&raw const UNIX_LISTENERS).iter() {
        if entry.active && entry.fd == sockfd {
            return Some((entry.path, entry.path_len));
        }
    }
    None
}

pub(super) unsafe fn write_sockaddr_in(addr: *mut u8, addrlen: *mut u32, ip: [u8; 4], port: u16) {
    write_sockaddr_pretty(addr, addrlen, ip, port);
}

unsafe fn write_unix_sockaddr_out(sockfd: i32, addr: *mut u8, addrlen: *mut u32, cap: u32) {
    let bound = lookup_unix_bound_path(sockfd);
    let _smap = crate::process::SmapUserAccessGuard::enter();
    if cap >= 2 {
        core::ptr::write_unaligned(addr as *mut u16, AF_UNIX_FAMILY);
        if let Some((path, plen)) = bound {
            let copy_n = plen.min((cap as usize).saturating_sub(2));
            if copy_n > 0 {
                core::ptr::copy_nonoverlapping(path.as_ptr(), addr.add(2), copy_n);
            }
            *addrlen = (2 + plen) as u32;
        } else {
            *addrlen = 2;
        }
    } else {
        *addrlen = 2;
    }
}

/// Queries the local socket address of `sockfd` into `addr`.
///
/// # Safety
/// `addr` and `addrlen` are validated via `validate_required_out_buf_with_len`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getsockname(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> i32 {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF);
    }
    let cap = match validate_required_out_buf_with_len(addr, addrlen) {
        Ok(c) => c,
        Err(e) => return set_errno_ret(e),
    };
    if is_kernel_fd(sockfd) {
        let (ip, port) = kernel_socket_local_addr(sockfd);
        write_sockaddr_in(addr, addrlen, ip, port);
        return 0;
    }
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        write_sockaddr_in(addr, addrlen, [10, 0, 2, 15], 40000);
        return 0;
    }
    write_unix_sockaddr_out(sockfd, addr, addrlen, cap);
    0
}

/// Queries the connected peer address of `sockfd` into `addr`.
///
/// # Safety
/// `addr` and `addrlen` are validated via `validate_required_out_buf_with_len`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getpeername(sockfd: i32, addr: *mut u8, addrlen: *mut u32) -> i32 {
    *crate::__errno_location() = 0;
    if sockfd < 0 {
        return set_errno_ret(EBADF);
    }
    let cap = match validate_required_out_buf_with_len(addr, addrlen) {
        Ok(c) => c,
        Err(e) => return set_errno_ret(e),
    };
    if is_kernel_fd(sockfd) {
        let (ip, port) = kernel_socket_peer_addr(sockfd);
        write_sockaddr_in(addr, addrlen, ip, port);
        return 0;
    }
    if sockfd >= VNET_BASE && sockfd < VNET_BASE + MAX_VNET as i32 {
        write_sockaddr_in(addr, addrlen, [10, 0, 2, 2], 80);
        return 0;
    }
    write_unix_sockaddr_out(sockfd, addr, addrlen, cap);
    0
}
