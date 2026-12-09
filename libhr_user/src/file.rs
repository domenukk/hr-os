//! Capability-authenticated filesystem IPC client wrappers (`open`, `close`, `read`, `write`, `stat`).
//!
//! Zero direct Ring-0 memory dereferences: discovers the FS server port and full 64-bit capability
//! token via `SYS_PORT_LOOKUP(SERVICE_ID_FS, &mut out)` (or pre-provisioned capability slots via
//! [`hr_user_fs_set_service_cap`]) and allocates a dedicated per-process reply port + 64-bit token
//! via `SYS_PORT_CREATE` / `SYS_PORT_GET_CAP`.

use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

pub use libhr_common::kernel_layout::{
    FS_MSG_CACHE_STATS, FS_MSG_CLOSE, FS_MSG_DELETE, FS_MSG_FSTAT, FS_MSG_MKDIR, FS_MSG_MOUNT,
    FS_MSG_OPEN, FS_MSG_READ, FS_MSG_READDIR, FS_MSG_SEEK, FS_MSG_STAT, FS_MSG_SYNC,
    FS_MSG_TRUNCATE, FS_MSG_UNMOUNT, FS_MSG_VMO_READ, FS_MSG_VMO_WRITE, FS_MSG_WRITE,
};
use libhr_common::syscall::EACCES;

use crate::syscall::{
    syscall0, syscall1, syscall2, syscall3, ServicePortCap, SERVICE_ID_FS, SYS_GETPID,
    SYS_PORT_CREATE, SYS_PORT_GET_CAP, SYS_PORT_LOOKUP, SYS_PORT_RECV, SYS_PORT_SEND, SYS_YIELD,
};

const FS_RESP_ERROR: i64 = 201;
const IPC_MSG_BYTES: i64 = 56;
const PORT_RECV_EMPTY: i64 = -2;
const UNINITIALIZED_PORT: i64 = -1;

static FS_SPINLOCK: AtomicBool = AtomicBool::new(false);
static FS_SERVICE_PORT: AtomicI64 = AtomicI64::new(UNINITIALIZED_PORT);
static FS_SERVICE_CAP: AtomicI64 = AtomicI64::new(0);
static FS_REPLY_PORT: AtomicI64 = AtomicI64::new(UNINITIALIZED_PORT);
static FS_REPLY_CAP: AtomicI64 = AtomicI64::new(0);

struct FsLockGuard;

impl FsLockGuard {
    #[inline]
    fn acquire() -> Self {
        while FS_SPINLOCK.load(Ordering::Relaxed) || FS_SPINLOCK.swap(true, Ordering::Acquire) {
            unsafe {
                syscall0(SYS_YIELD);
            }
        }
        Self
    }
}

impl Drop for FsLockGuard {
    #[inline]
    fn drop(&mut self) {
        FS_SPINLOCK.store(false, Ordering::Release);
    }
}

/// Installs an explicitly delegated FS service `(port_id, cap_token)` capability slot for this
/// process, preserving the full 64-bit capability token without touching Ring-0 kernel memory.
#[no_mangle]
pub extern "C" fn hr_user_fs_set_service_cap(port_id: i64, cap_token: i64) -> i64 {
    if port_id < 0 || cap_token == 0 {
        return -libhr_common::syscall::EINVAL;
    }
    let _guard = FsLockGuard::acquire();
    FS_SERVICE_PORT.store(port_id, Ordering::Release);
    FS_SERVICE_CAP.store(cap_token, Ordering::Release);
    0
}

/// Resolves the FS server `(port_id, full_64bit_cap_token)` via `SYS_PORT_LOOKUP`.
unsafe fn resolve_fs_service_locked() -> Result<(i64, i64), i64> {
    let cached_port = FS_SERVICE_PORT.load(Ordering::Acquire);
    let cached_cap = FS_SERVICE_CAP.load(Ordering::Acquire);
    if cached_port >= 0 && cached_cap != 0 {
        return Ok((cached_port, cached_cap));
    }

    let mut out = ServicePortCap::default();
    let rc = syscall2(
        SYS_PORT_LOOKUP,
        SERVICE_ID_FS,
        (&raw mut out) as usize as i64,
    );
    if rc < 0 {
        return Err(rc);
    }
    if out.port_id < 0 || out.cap_token == 0 {
        return Err(-EACCES);
    }
    FS_SERVICE_PORT.store(out.port_id, Ordering::Release);
    FS_SERVICE_CAP.store(out.cap_token, Ordering::Release);
    Ok((out.port_id, out.cap_token))
}

/// Allocates (or returns cached) dedicated reply port and full 64-bit receive capability token.
unsafe fn resolve_fs_reply_port_locked() -> Result<(i64, i64), i64> {
    let cached_port = FS_REPLY_PORT.load(Ordering::Acquire);
    let cached_cap = FS_REPLY_CAP.load(Ordering::Acquire);
    if cached_port >= 0 && cached_cap != 0 {
        return Ok((cached_port, cached_cap));
    }

    let port_id = syscall0(SYS_PORT_CREATE);
    if port_id < 0 {
        return Err(port_id);
    }
    let cap_token = syscall1(SYS_PORT_GET_CAP, port_id);
    if cap_token <= 0 && cap_token == 0 {
        return Err(-EACCES);
    }
    // Note: valid 64-bit tokens may have bit 63 set; small negative values (-4095..-1) are errnos.
    if (-4095..0).contains(&cap_token) {
        return Err(cap_token);
    }
    FS_REPLY_PORT.store(port_id, Ordering::Release);
    FS_REPLY_CAP.store(cap_token, Ordering::Release);
    Ok((port_id, cap_token))
}

unsafe fn fs_port_send(
    port: i64,
    sender_pid: i64,
    cap_token_64: i64,
    msg_type: i64,
    params: [i64; 4],
) -> i64 {
    let msg: [i64; 7] = [
        sender_pid,
        cap_token_64,
        msg_type,
        params[0],
        params[1],
        params[2],
        params[3],
    ];
    syscall3(
        SYS_PORT_SEND,
        port,
        msg.as_ptr() as usize as i64,
        IPC_MSG_BYTES,
    )
}

unsafe fn fs_port_recv(port_id: i64, token_64: i64, out_arr: &mut [i64; 5]) -> i64 {
    syscall3(
        SYS_PORT_RECV,
        port_id,
        token_64,
        out_arr.as_mut_ptr() as usize as i64,
    )
}

/// Sends a capability-authenticated IPC request to the FS server and awaits the reply on this
/// process's dedicated reply port.
unsafe fn fs_call(msg_type: i64, p0: i64, p1: i64, p2: i64) -> i64 {
    let _guard = FsLockGuard::acquire();
    let (server_port, server_cap) = match resolve_fs_service_locked() {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    let (reply_port, reply_cap) = match resolve_fs_reply_port_locked() {
        Ok(pair) => pair,
        Err(err) => return err,
    };
    let caller_pid = syscall0(SYS_GETPID);
    if caller_pid < 0 {
        return caller_pid;
    }

    let send_res = fs_port_send(
        server_port,
        caller_pid,
        server_cap,
        msg_type,
        [p0, p1, p2, reply_port],
    );
    if send_res < 0 {
        return send_res;
    }

    let mut out_arr: [i64; 5] = [0; 5];
    loop {
        let recv_res = fs_port_recv(reply_port, reply_cap, &mut out_arr);
        if recv_res >= 0 {
            break;
        }
        if recv_res != PORT_RECV_EMPTY {
            return recv_res;
        }
        syscall0(SYS_YIELD);
    }

    if out_arr[0] == FS_RESP_ERROR {
        let code = out_arr[1];
        return if code < 0 { code } else { -code.max(1) };
    }
    out_arr[1]
}

/// Open a file. Returns file descriptor on success, or negative error code.
///
/// # Safety
/// `path` must point to a valid null-terminated C path string mapped in the caller's address space.
#[no_mangle]
pub unsafe extern "C" fn hr_user_open(path: *const u8) -> i64 {
    fs_call(FS_MSG_OPEN, path as usize as i64, 0, 0)
}

/// Close a file descriptor.
///
/// # Safety
/// Must be invoked inside an HR-OS userspace context with mapped FS server IPC globals.
#[no_mangle]
pub unsafe extern "C" fn hr_user_close(fd: i64) -> i64 {
    fs_call(FS_MSG_CLOSE, fd, 0, 0)
}

/// Read up to `len` bytes from `fd` into `buf`.
///
/// # Safety
/// `buf` must be writable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_read(fd: i64, buf: *mut u8, len: i64) -> i64 {
    fs_call(FS_MSG_READ, fd, buf as usize as i64, len)
}

/// Write up to `len` bytes from `buf` to `fd`.
///
/// # Safety
/// `buf` must be readable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_write(fd: i64, buf: *const u8, len: i64) -> i64 {
    fs_call(FS_MSG_WRITE, fd, buf as usize as i64, len)
}

/// Get the size of a file given its file descriptor.
#[repr(C)]
pub struct Stat {
    pub file_size: u32,
    pub file_attrs: u32,
    pub fs_type: u32,
    pub zeros: u32,
}

/// Get file metadata given its path.
///
/// # Safety
/// `path` must point to a valid null-terminated C string and `stat_buf` to a writable [`Stat`].
#[no_mangle]
pub unsafe extern "C" fn hr_user_stat(path: *const u8, stat_buf: *mut Stat) -> i64 {
    fs_call(
        FS_MSG_STAT,
        path as usize as i64,
        stat_buf as usize as i64,
        0,
    )
}

/// Get file metadata given its file descriptor.
///
/// # Safety
/// `stat_buf` must point to a writable, aligned [`Stat`] buffer.
#[no_mangle]
pub unsafe extern "C" fn hr_user_fstat(fd: i64, stat_buf: *mut Stat) -> i64 {
    fs_call(FS_MSG_FSTAT, fd, stat_buf as usize as i64, 0)
}

/// Seek to an offset in a file via `FS_MSG_SEEK` capability IPC. Returns the new offset on success.
///
/// # Safety
/// Must be called in an HR-OS userspace context with mapped FS server IPC capabilities.
#[no_mangle]
pub unsafe extern "C" fn hr_user_seek(fd: i64, offset: i64, whence: i64) -> i64 {
    fs_call(FS_MSG_SEEK, fd, offset, whence)
}

pub struct File {
    fd: i64,
}

impl File {
    pub fn open(path: &str) -> Result<Self, i64> {
        let mut path_buf = [0u8; 256];
        let bytes = path.as_bytes();
        let len = core::cmp::min(bytes.len(), 255);
        path_buf[..len].copy_from_slice(&bytes[..len]);
        path_buf[len] = 0;

        let res = unsafe { hr_user_open(path_buf.as_ptr()) };
        if res < 0 {
            Err(res)
        } else {
            Ok(Self { fd: res })
        }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, i64> {
        let res = unsafe { hr_user_read(self.fd, buf.as_mut_ptr(), buf.len() as i64) };
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    pub fn write(&mut self, buf: &[u8]) -> Result<usize, i64> {
        let res = unsafe { hr_user_write(self.fd, buf.as_ptr(), buf.len() as i64) };
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    pub fn seek(&mut self, offset: i64) -> Result<u64, i64> {
        let res = unsafe { hr_user_seek(self.fd, offset, 0) };
        if res < 0 {
            Err(res)
        } else {
            Ok(res as u64)
        }
    }

    pub fn fstat(&self) -> Result<Stat, i64> {
        let mut stat_buf = Stat {
            file_size: 0,
            file_attrs: 0,
            fs_type: 0,
            zeros: 0,
        };
        let res = unsafe { hr_user_fstat(self.fd, &mut stat_buf) };
        if res < 0 {
            Err(res)
        } else {
            Ok(stat_buf)
        }
    }

    pub fn stat(path: &str) -> Result<Stat, i64> {
        let mut path_buf = [0u8; 256];
        let bytes = path.as_bytes();
        let len = core::cmp::min(bytes.len(), 255);
        path_buf[..len].copy_from_slice(&bytes[..len]);
        path_buf[len] = 0;

        let mut stat_buf = Stat {
            file_size: 0,
            file_attrs: 0,
            fs_type: 0,
            zeros: 0,
        };
        let res = unsafe { hr_user_stat(path_buf.as_ptr(), &mut stat_buf) };
        if res < 0 {
            Err(res)
        } else {
            Ok(stat_buf)
        }
    }

    pub fn close(self) -> Result<(), i64> {
        let res = unsafe { hr_user_close(self.fd) };
        core::mem::forget(self);
        if res < 0 {
            Err(res)
        } else {
            Ok(())
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let res = unsafe { hr_user_close(self.fd) };
        if res < 0 {
            unsafe {
                crate::console::hr_user_print(
                    c"[libhr_user] File::drop close failed: ".as_ptr().cast(),
                );
                crate::console::hr_user_print_num(res);
                crate::console::hr_user_print(c"\n".as_ptr().cast());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{MOCK_SYSCALL_FN, MOCK_SYSCALL_LOCK};

    const HIGH_64BIT_SRV_CAP: i64 = 0x5A5A_1234_9ABC_DEF1u64 as i64;
    const HIGH_64BIT_REPLY_CAP: i64 = -0x1234_5678_0000_0001i64; // bit 63 set!

    static OBSERVED_SEND_CAP: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_RECV_CAP: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_REPLY_PORT: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_MSG_TYPE: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_P0: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_P1: AtomicI64 = AtomicI64::new(0);
    static OBSERVED_P2: AtomicI64 = AtomicI64::new(0);
    static MOCK_RESP_TYPE: AtomicI64 = AtomicI64::new(200);
    static MOCK_RESP_VAL: AtomicI64 = AtomicI64::new(13);

    fn mock_fs_syscall(nr: i64, a1: i64, a2: i64, a3: i64, _a4: i64) -> i64 {
        unsafe {
            match nr {
                SYS_PORT_LOOKUP => {
                    assert_eq!(a1, SERVICE_ID_FS);
                    let out = &mut *(a2 as usize as *mut ServicePortCap);
                    out.port_id = 7;
                    out.cap_token = HIGH_64BIT_SRV_CAP;
                    0
                }
                SYS_PORT_CREATE => 19,
                SYS_PORT_GET_CAP => {
                    assert_eq!(a1, 19);
                    HIGH_64BIT_REPLY_CAP
                }
                SYS_GETPID => 42,
                SYS_PORT_SEND => {
                    assert_eq!(a1, 7);
                    assert_eq!(a3, 56);
                    let msg = &*(a2 as usize as *const [i64; 7]);
                    assert_eq!(msg[0], 42);
                    OBSERVED_SEND_CAP.store(msg[1], Ordering::Release);
                    OBSERVED_MSG_TYPE.store(msg[2], Ordering::Release);
                    OBSERVED_P0.store(msg[3], Ordering::Release);
                    OBSERVED_P1.store(msg[4], Ordering::Release);
                    OBSERVED_P2.store(msg[5], Ordering::Release);
                    OBSERVED_REPLY_PORT.store(msg[6], Ordering::Release);
                    0
                }
                SYS_PORT_RECV => {
                    assert_eq!(a1, 19);
                    OBSERVED_RECV_CAP.store(a2, Ordering::Release);
                    let out = &mut *(a3 as usize as *mut [i64; 5]);
                    out[0] = MOCK_RESP_TYPE.load(Ordering::Acquire);
                    out[1] = MOCK_RESP_VAL.load(Ordering::Acquire);
                    0
                }
                _ => -38,
            }
        }
    }

    fn reset_mock_fs_state(resp_type: i64, resp_val: i64) {
        FS_SERVICE_PORT.store(UNINITIALIZED_PORT, Ordering::Release);
        FS_SERVICE_CAP.store(0, Ordering::Release);
        FS_REPLY_PORT.store(UNINITIALIZED_PORT, Ordering::Release);
        FS_REPLY_CAP.store(0, Ordering::Release);
        OBSERVED_SEND_CAP.store(0, Ordering::Release);
        OBSERVED_RECV_CAP.store(0, Ordering::Release);
        OBSERVED_REPLY_PORT.store(0, Ordering::Release);
        OBSERVED_MSG_TYPE.store(0, Ordering::Release);
        OBSERVED_P0.store(0, Ordering::Release);
        OBSERVED_P1.store(0, Ordering::Release);
        OBSERVED_P2.store(0, Ordering::Release);
        MOCK_RESP_TYPE.store(resp_type, Ordering::Release);
        MOCK_RESP_VAL.store(resp_val, Ordering::Release);
    }

    #[test]
    fn test_fs_uses_sys_port_lookup_full_64bit_caps_and_dedicated_reply_port() {
        while MOCK_SYSCALL_LOCK.load(Ordering::Relaxed)
            || MOCK_SYSCALL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        reset_mock_fs_state(200, 13);
        MOCK_SYSCALL_FN.store(mock_fs_syscall as MockFnPtr as usize, Ordering::Release);

        let fd = unsafe { hr_user_open(c"/etc/motd".as_ptr().cast()) };
        MOCK_SYSCALL_FN.store(0, Ordering::Release);
        MOCK_SYSCALL_LOCK.store(false, Ordering::Release);

        assert_eq!(fd, 13);
        assert_eq!(OBSERVED_MSG_TYPE.load(Ordering::Acquire), FS_MSG_OPEN);
        assert_eq!(
            OBSERVED_SEND_CAP.load(Ordering::Acquire),
            HIGH_64BIT_SRV_CAP
        );
        assert_eq!(
            OBSERVED_RECV_CAP.load(Ordering::Acquire),
            HIGH_64BIT_REPLY_CAP
        );
        assert_eq!(OBSERVED_REPLY_PORT.load(Ordering::Acquire), 19);
    }

    #[test]
    fn test_hr_user_seek_routes_via_fs_msg_seek_ipc_and_propagates_errors() {
        while MOCK_SYSCALL_LOCK.load(Ordering::Relaxed)
            || MOCK_SYSCALL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        reset_mock_fs_state(200, 4096);
        MOCK_SYSCALL_FN.store(mock_fs_syscall as MockFnPtr as usize, Ordering::Release);

        let new_off = unsafe { hr_user_seek(5, 4096, 1) };
        assert_eq!(new_off, 4096);
        assert_eq!(OBSERVED_MSG_TYPE.load(Ordering::Acquire), FS_MSG_SEEK);
        assert_eq!(OBSERVED_P0.load(Ordering::Acquire), 5);
        assert_eq!(OBSERVED_P1.load(Ordering::Acquire), 4096);
        assert_eq!(OBSERVED_P2.load(Ordering::Acquire), 1);

        MOCK_RESP_TYPE.store(FS_RESP_ERROR, Ordering::Release);
        MOCK_RESP_VAL.store(-9, Ordering::Release);
        let err_rc = unsafe { hr_user_seek(99, 0, 0) };
        MOCK_SYSCALL_FN.store(0, Ordering::Release);
        MOCK_SYSCALL_LOCK.store(false, Ordering::Release);

        assert_eq!(err_rc, -9);
    }

    type MockFnPtr = fn(i64, i64, i64, i64, i64) -> i64;
}
