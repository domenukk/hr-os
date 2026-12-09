//! POSIX `getaddrinfo` / `freeaddrinfo` / `gai_strerror` / `gethostname` and `select()`
//! entry points backed by the RFC 1035 DNS resolver and bare-metal socket readiness table.

use super::*;

/// glibc `<netdb.h>` `EAI_NONAME` error code (`NAME OR SERVICE NOT KNOWN`).
pub const EAI_NONAME: i32 = -2;
/// glibc `<netdb.h>` `EAI_MEMORY` error code.
pub const EAI_MEMORY: i32 = -10;
const AI_PASSIVE_FLAG: i32 = 0x0001;

#[repr(C)]
pub(crate) struct sockaddr_in {
    pub(crate) sin_family: u16,
    pub(crate) sin_port: u16,
    pub(crate) sin_addr: u32,
    pub(crate) sin_zero: [u8; 8],
}

#[repr(C)]
struct addrinfo {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    _pad: u32,
    ai_addr: *mut sockaddr_in,
    ai_canonname: *mut u8,
    ai_next: *mut addrinfo,
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getaddrinfo(
    node: *const u8,
    service: *const u8,
    hints: *const u8,
    res: *mut *mut u8,
) -> i32 {
    if res.is_null()
        || !crate::process::access_ok_write(res as u64, core::mem::size_of::<*mut u8>() as u64)
    {
        return EAI_NONAME;
    }
    *res = core::ptr::null_mut();

    if !hints.is_null()
        && !crate::process::access_ok_read(hints as u64, core::mem::size_of::<addrinfo>() as u64)
    {
        return EAI_NONAME;
    }
    if !service.is_null() && !crate::process::access_ok_cstr(service, 64) {
        return EAI_NONAME;
    }

    let resolved_ip = if node.is_null() {
        let passive = !hints.is_null() && (*(hints as *const i32) & AI_PASSIVE_FLAG) != 0;
        if passive {
            0u32
        } else {
            pack_ipv4_le(127, 0, 0, 1)
        }
    } else {
        let Some(hostname_len) = crate::process::access_ok_string(node, 256) else {
            return EAI_NONAME;
        };
        if hostname_len == 0 || hostname_len >= 256 {
            return EAI_NONAME;
        }
        let mut hostname_buf = [0u8; 256];
        core::ptr::copy_nonoverlapping(node, hostname_buf.as_mut_ptr(), hostname_len);
        let Some(octets) = resolve_hostname_opt(&hostname_buf[..hostname_len]) else {
            return EAI_NONAME;
        };
        u32::from_le_bytes(octets)
    };

    let Some(port) = parse_port_from_service(service) else {
        return EAI_NONAME;
    };
    let sa = crate::memory::malloc(core::mem::size_of::<sockaddr_in>()) as *mut sockaddr_in;
    if sa.is_null() {
        return EAI_MEMORY;
    }
    (*sa).sin_family = 2;
    (*sa).sin_port = port.to_be();
    (*sa).sin_addr = resolved_ip;
    (*sa).sin_zero = [0; 8];

    let ai = crate::memory::malloc(core::mem::size_of::<addrinfo>()) as *mut addrinfo;
    if ai.is_null() {
        crate::memory::free(sa as *mut u8);
        return EAI_MEMORY;
    }
    (*ai).ai_flags = 0;
    (*ai).ai_family = 2;
    (*ai).ai_socktype = 1;
    (*ai).ai_protocol = 6;
    (*ai).ai_addrlen = 16;
    (*ai)._pad = 0;
    (*ai).ai_addr = sa;
    (*ai).ai_canonname = core::ptr::null_mut();
    (*ai).ai_next = core::ptr::null_mut();

    *res = ai as *mut u8;
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn freeaddrinfo(res: *mut u8) {
    if !res.is_null() {
        let ai = res as *mut addrinfo;
        if !(*ai).ai_addr.is_null() {
            crate::memory::free((*ai).ai_addr as *mut u8);
        }
        crate::memory::free(res);
    }
}

/// # Safety
/// Safe C-ABI string pointer return.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gai_strerror(_errcode: i32) -> *const u8 {
    c"Name or service not known".as_ptr().cast::<u8>()
}

/// # Safety
/// `name` must be writable for `len` bytes when non-null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gethostname(name: *mut u8, len: usize) -> i32 {
    if name.is_null() || len < 6 {
        return set_errno_ret(EINVAL);
    }
    if !crate::process::access_ok_write(name as u64, 5) {
        return set_errno_ret(EFAULT);
    }
    let hostname = b"hros\0";
    core::ptr::copy_nonoverlapping(hostname.as_ptr(), name, 5);
    0
}

pub(crate) unsafe fn parse_port_from_service(service: *const u8) -> Option<u16> {
    if service.is_null() {
        return Some(80);
    }
    let first = *service;
    if first == 0 {
        return Some(0);
    }
    if first.is_ascii_digit() || first == b'+' || first == b'-' {
        if first == b'-' {
            return None;
        }
        let mut i = usize::from(first == b'+');
        let mut digits = 0usize;
        let mut port: u32 = 0;
        while *service.add(i) != 0 {
            let c = *service.add(i);
            if !c.is_ascii_digit() {
                return None;
            }
            port = port.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
            if port > u32::from(u16::MAX) {
                return None;
            }
            digits += 1;
            i += 1;
        }
        return if digits > 0 { Some(port as u16) } else { None };
    }
    if starts_with_cstr(service, b"http\0") {
        return Some(80);
    }
    if starts_with_cstr(service, b"https\0") {
        return Some(443);
    }
    if starts_with_cstr(service, b"dns\0") || starts_with_cstr(service, b"domain\0") {
        return Some(53);
    }
    if starts_with_cstr(service, b"ftp\0") {
        return Some(21);
    }
    None
}

unsafe fn starts_with_cstr(s: *const u8, pattern: &[u8]) -> bool {
    for (i, &p) in pattern.iter().enumerate() {
        if p == 0 {
            return *s.add(i) == 0;
        }
        if *s.add(i) != p {
            return false;
        }
    }
    true
}

/// # Safety
/// Non-null fd_set and timeout pointers must reference valid user/kernel memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn select(
    nfds: i32,
    readfds: *mut [u64; 16],
    writefds: *mut [u64; 16],
    exceptfds: *mut [u64; 16],
    timeout: *mut [i64; 2],
) -> i32 {
    const FD_SETSIZE: i32 = 1024;
    const FD_SET_BYTES: u64 = core::mem::size_of::<[u64; 16]>() as u64;
    if !(0..=FD_SETSIZE).contains(&nfds) {
        return set_errno_ret(EINVAL);
    }
    if (!readfds.is_null() && !crate::process::access_ok_write(readfds as u64, FD_SET_BYTES))
        || (!writefds.is_null() && !crate::process::access_ok_write(writefds as u64, FD_SET_BYTES))
        || (!exceptfds.is_null()
            && !crate::process::access_ok_write(exceptfds as u64, FD_SET_BYTES))
        || (!timeout.is_null() && !crate::process::access_ok_read(timeout as u64, 16))
    {
        return set_errno_ret(EFAULT);
    }

    let deadline_ns: Option<u128> = if !timeout.is_null() {
        let tv = core::ptr::read_unaligned(timeout);
        if tv[0] < 0 || !(0..1_000_000).contains(&tv[1]) {
            return set_errno_ret(EINVAL);
        }
        let rel_ns = (tv[0] as u128)
            .saturating_mul(1_000_000_000)
            .saturating_add((tv[1] as u128) * 1_000);
        Some(crate::pthread::read_clock_nanos(1).saturating_add(rel_ns))
    } else {
        None
    };

    let req_read = if !readfds.is_null() {
        *readfds
    } else {
        [0u64; 16]
    };
    let req_write = if !writefds.is_null() {
        *writefds
    } else {
        [0u64; 16]
    };
    if !exceptfds.is_null() {
        *exceptfds = [0u64; 16];
    }

    let mut spins = 0u32;
    const MAX_SELECT_SPINS: u32 = 2_000_000;
    loop {
        let mut out_read = [0u64; 16];
        let mut out_write = [0u64; 16];
        let mut count = 0i32;

        if !readfds.is_null() {
            for fd in 0..nfds {
                let word = (fd / 64) as usize;
                let mask = 1u64 << (fd % 64);
                if (req_read[word] & mask) != 0 && has_data(fd) {
                    out_read[word] |= mask;
                    count += 1;
                }
            }
        }
        if !writefds.is_null() {
            for fd in 0..nfds {
                let word = (fd / 64) as usize;
                let mask = 1u64 << (fd % 64);
                if (req_write[word] & mask) != 0 {
                    let writable = if fd >= VNET_BASE && fd < VNET_BASE + MAX_VNET as i32 {
                        vnet_is_connected(fd)
                    } else if is_kernel_fd(fd) {
                        kernel_is_connected(fd)
                    } else {
                        true
                    };
                    if writable {
                        out_write[word] |= mask;
                        count += 1;
                    }
                }
            }
        }

        let expired = match deadline_ns {
            Some(dl) => crate::pthread::read_clock_nanos(1) >= dl || spins >= MAX_SELECT_SPINS,
            None => true,
        };
        if count > 0 || expired {
            if !readfds.is_null() {
                *readfds = out_read;
            }
            if !writefds.is_null() {
                *writefds = out_write;
            }
            return count;
        }
        spins += 1;
        crate::pthread::sleep_yield();
    }
}
