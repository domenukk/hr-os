//! Compiler-compatible runtime symbols and entry point.
//!
//! Provides `_start`, public syscall trampolines, and all symbols that the
//! HR-Lang compiler (`src/codegen/runtime.rs`) emits calls to when generating
//! object code for bare-metal / freestanding targets.

use crate::syscall::{
    self, syscall0, syscall1, syscall2, syscall3, SYS_ACCEPT, SYS_LISTEN, SYS_PORT_RECV,
    SYS_PORT_SEND, SYS_RECV, SYS_SEND, SYS_SOCKET, SYS_WRITE,
};

// ─── _start Entry Point ────────────────────────────────────────────────────

#[cfg(target_os = "none")]
extern "C" {
    fn main() -> i64;
}

/// ELF entry point for userspace programs linked against libhr_runtime.a.
///
/// Calls the user's `main` function and exits with its return value.
///
/// # Safety
/// Must only be invoked by the OS ELF loader as the initial process entry point.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "C" fn _start() -> ! {
    let result = main();
    crate::process::hr_user_exit(result)
}

// ─── Public Syscall Trampolines ────────────────────────────────────────────

/// Zero-argument syscall trampoline for HR-Lang compiled code.
///
/// # Safety
/// `nr` must be a valid HR-OS syscall number requiring zero pointer arguments.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall0(nr: i64) -> i64 {
    syscall0(nr)
}

/// One-argument syscall trampoline for HR-Lang compiled code.
///
/// # Safety
/// `nr` and `a1` must satisfy the ABI contract of the target HR-OS syscall.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall1(nr: i64, a1: i64) -> i64 {
    syscall1(nr, a1)
}

/// Two-argument syscall trampoline for HR-Lang compiled code.
///
/// # Safety
/// `nr`, `a1`, and `a2` must satisfy the ABI contract of the target HR-OS syscall.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall2(nr: i64, a1: i64, a2: i64) -> i64 {
    syscall2(nr, a1, a2)
}

/// Three-argument syscall trampoline for HR-Lang compiled code.
///
/// # Safety
/// `nr` and `a1`..`a3` must satisfy the ABI contract of the target HR-OS syscall.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall3(nr: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    syscall3(nr, a1, a2, a3)
}

/// Four-argument syscall trampoline for HR-Lang compiled code.
///
/// # Safety
/// `nr` and `a1`..`a4` must satisfy the ABI contract of the target HR-OS syscall.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall4(nr: i64, a1: i64, a2: i64, a3: i64, a4: i64) -> i64 {
    syscall::syscall4(nr, a1, a2, a3, a4)
}

// ─── Compiler-Compatible Runtime Symbols ───────────────────────────────────

/// Runtime initialization (no-op for userspace).
///
/// # Safety
/// Safe to call from generated startup code before `main`.
#[no_mangle]
pub unsafe extern "C" fn hr_runtime_init() {}

/// Runtime cleanup (no-op for userspace).
///
/// # Safety
/// Safe to call from generated shutdown code after `main`.
#[no_mangle]
pub unsafe extern "C" fn hr_runtime_cleanup() {}

/// Array bounds-check panic. Prints an error message and exits.
///
/// # Safety
/// Must be called in an HR-OS userspace context; terminates the calling process via `SYS_EXIT`.
#[no_mangle]
pub unsafe extern "C" fn hr_oob_panic(index: i64, len: i64) -> ! {
    // Write error message components to stdout (fd 1)
    let prefix = b"Array index out of bounds: index ";
    syscall3(SYS_WRITE, 1, prefix.as_ptr() as i64, prefix.len() as i64);
    crate::console::hr_user_print_num(index);
    let mid = b" but length is ";
    syscall3(SYS_WRITE, 1, mid.as_ptr() as i64, mid.len() as i64);
    crate::console::hr_user_print_num(len);
    let suffix = b". Stay in your lane!\n";
    syscall3(SYS_WRITE, 1, suffix.as_ptr() as i64, suffix.len() as i64);
    crate::process::hr_user_exit(1)
}

/// Print an integer to stdout. Delegates to `hr_user_print_num`.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_WRITE` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_print_int(val: i64) {
    crate::console::hr_user_print_num(val);
    let nl = b"\n";
    syscall3(SYS_WRITE, 1, nl.as_ptr() as i64, 1);
}

/// Print a null-terminated string to stdout. Delegates to `hr_user_print`.
///
/// # Safety
/// `ptr` must be null or point to a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_print_str(ptr: *const i8) {
    crate::console::hr_user_print(ptr as *const u8);
    let nl = b"\n";
    syscall3(SYS_WRITE, 1, nl.as_ptr() as i64, 1);
}

/// Concatenate two null-terminated strings, returning a new allocation.
///
/// # Safety
/// `a` and `b` must each be null or point to a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_concat(a: *const i8, b: *const i8) -> *mut i8 {
    let len_a = libhr_common::str::c_strlen(a as *const u8);
    let len_b = libhr_common::str::c_strlen(b as *const u8);
    let total = len_a + len_b;

    let buf = crate::malloc::hr_user_malloc((total + 1) as i64);
    if buf.is_null() {
        return core::ptr::null_mut();
    }

    libhr_common::mem::c_memcpy(buf, a as *const u8, len_a);
    libhr_common::mem::c_memcpy(buf.add(len_a), b as *const u8, len_b);
    *buf.add(total) = 0;
    buf as *mut i8
}

/// Compare two null-terminated strings. Returns 1 if equal, 0 if not.
///
/// # Safety
/// `a` and `b` must each be null or point to a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_eq(a: *const i8, b: *const i8) -> i64 {
    i64::from(libhr_common::str::hr_str_eq(a as *const u8, b as *const u8))
}

/// Return the length of a null-terminated string.
///
/// # Safety
/// `s` must be null or point to a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_len(s: *const i8) -> i64 {
    libhr_common::str::c_strlen(s as *const u8) as i64
}

/// Duplicate a null-terminated string, returning a new allocation.
///
/// # Safety
/// `s` must be null or point to a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_dup(s: *const i8) -> *mut i8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = libhr_common::str::c_strlen(s as *const u8);
    let buf = crate::malloc::hr_user_malloc((len + 1) as i64);
    if buf.is_null() {
        return core::ptr::null_mut();
    }
    libhr_common::mem::c_memcpy(buf, s as *const u8, len);
    *buf.add(len) = 0;
    buf as *mut i8
}

/// Free a string previously allocated by `hr_str_dup` or `hr_str_concat`.
///
/// # Safety
/// `s` must be null or point to memory from `hr_user_malloc`.
/// Currently a no-op (bump allocator), but the symbol must exist for linking.
#[no_mangle]
pub unsafe extern "C" fn hr_str_free(s: *mut i8) {
    if !s.is_null() {
        crate::malloc::hr_user_free(s as *mut u8);
    }
}

/// Native memcpy wrapper for LLVM codegen string operations.
/// The codegen emits calls to `hr_memcpy` (prefixed) rather than libc `memcpy`.
///
/// # Safety
/// `dst` and `src` must be valid for reads/writes of `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    libhr_common::mem::c_memcpy(dst, src, n)
}

// ─── IPC Wrappers (Port IPC) ────────────────────────────────────────────────

/// Send a message to an IPC port. Maps to syscall 52 (sys_port_send).
///
/// # Safety
/// `msg` must be readable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_ipc_send(port: i64, msg: *const u8, len: i64) -> i64 {
    syscall3(SYS_PORT_SEND, port, msg as i64, len)
}

/// Receive a 5-word (`40`-byte) message from an IPC port (`SYS_PORT_RECV`: `arg0 = port`,
/// `arg1 = token (0)`, `arg2 = out_arr_ptr`), copying up to `max` bytes into `buf`.
///
/// # Safety
/// `buf` must be writable for at least `max` bytes when `max > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_ipc_recv(port: i64, buf: *mut u8, max: i64) -> i64 {
    if max < 0 || (max > 0 && buf.is_null()) {
        return -(libhr_common::syscall::EINVAL);
    }
    let mut out_arr: [i64; 5] = [0; 5];
    let sender = syscall3(SYS_PORT_RECV, port, 0, out_arr.as_mut_ptr() as i64);
    if sender >= 0 && max > 0 {
        let copy_len = (max as usize).min(core::mem::size_of_val(&out_arr));
        libhr_common::mem::c_memcpy(buf, out_arr.as_ptr().cast::<u8>(), copy_len);
    }
    sender
}

// ─── TCP Convenience Wrappers ──────────────────────────────────────────────

/// Create a TCP socket, connect to the given IP and port, and return the fd.
///
/// # Safety
/// Must be called in an HR-OS userspace context where socket syscalls are valid.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_connect(ip: i64, port: i64) -> i64 {
    let fd = syscall3(SYS_SOCKET, 0, 0, 0);
    if fd < 0 {
        return fd;
    }
    let ret = crate::net::hr_user_connect(fd, ip, port);
    if ret < 0 {
        syscall1(crate::syscall::SYS_CLOSE, fd);
        return ret;
    }
    fd
}

/// Send data on a TCP socket.
///
/// # Safety
/// `buf` must be readable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_send(fd: i64, buf: *const u8, len: i64) -> i64 {
    syscall::syscall4(SYS_SEND, fd, buf as i64, len, 0)
}

/// Receive data from a TCP socket.
///
/// # Safety
/// `buf` must be writable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_recv(fd: i64, buf: *mut u8, len: i64) -> i64 {
    syscall::syscall4(SYS_RECV, fd, buf as i64, len, 0)
}

/// Create a TCP socket, bind to the given port, and start listening.
///
/// # Safety
/// Must be called in an HR-OS userspace context where socket syscalls are valid.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_listen(port: i64) -> i64 {
    let fd = syscall3(SYS_SOCKET, 0, 0, 0);
    if fd < 0 {
        return fd;
    }
    let ret = crate::net::hr_user_bind(fd, 0, port);
    if ret < 0 {
        syscall1(crate::syscall::SYS_CLOSE, fd);
        return ret;
    }
    let ret = syscall2(SYS_LISTEN, fd, 16);
    if ret < 0 {
        syscall1(crate::syscall::SYS_CLOSE, fd);
        return ret;
    }
    fd
}

/// Accept a connection on a listening TCP socket.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid listening `fd`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_accept(fd: i64) -> i64 {
    syscall3(SYS_ACCEPT, fd, 0, 0)
}

// ─── Alias Wrappers (canonical names from PROJECT.md) ──────────────────────

/// Allocate memory. Delegates to `hr_user_malloc`.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_BRK` manages the process heap.
#[no_mangle]
pub unsafe extern "C" fn hr_malloc(size: i64) -> *mut u8 {
    crate::malloc::hr_user_malloc(size)
}

/// Free memory. Delegates to `hr_user_free`.
///
/// # Safety
/// `ptr` must be null or a live pointer previously allocated by `hr_malloc` / `hr_realloc`.
#[no_mangle]
pub unsafe extern "C" fn hr_free(ptr: *mut u8) {
    crate::malloc::hr_user_free(ptr)
}

/// Reallocate memory. Delegates to `hr_user_realloc`.
///
/// # Safety
/// `ptr` must be null or a live pointer previously allocated by `hr_malloc` / `hr_realloc`.
#[no_mangle]
pub unsafe extern "C" fn hr_realloc(ptr: *mut u8, new_size: i64) -> *mut u8 {
    crate::malloc::hr_user_realloc(ptr, new_size)
}

/// Create a new IPC port.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_PORT_CREATE` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_port_create() -> i64 {
    crate::syscall::syscall0(crate::syscall::SYS_PORT_CREATE)
}

/// Destroy an existing IPC port.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_PORT_DESTROY` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_port_destroy(port: i64) -> i64 {
    crate::syscall::syscall1(crate::syscall::SYS_PORT_DESTROY, port)
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use crate::syscall::{MockSyscallFn, MOCK_SYSCALL_FN, MOCK_SYSCALL_LOCK};

    static LAST_NR: AtomicI64 = AtomicI64::new(0);
    static LAST_A1: AtomicI64 = AtomicI64::new(0);
    static LAST_A2: AtomicI64 = AtomicI64::new(0);
    static LAST_A3: AtomicI64 = AtomicI64::new(0);
    static CONNECT_PORT_SEEN: AtomicI64 = AtomicI64::new(0);
    static CONNECT_IP_SEEN: AtomicI64 = AtomicI64::new(0);

    fn mock_kernel_syscall(nr: i64, a1: i64, a2: i64, a3: i64, _a4: i64) -> i64 {
        LAST_NR.store(nr, Ordering::Release);
        LAST_A1.store(a1, Ordering::Release);
        LAST_A2.store(a2, Ordering::Release);
        LAST_A3.store(a3, Ordering::Release);
        match nr {
            crate::syscall::SYS_PIPE => {
                let fds_ptr = a1 as *mut i32;
                unsafe {
                    *fds_ptr = 7;
                    *fds_ptr.add(1) = 8;
                }
                0
            }
            crate::syscall::SYS_PORT_RECV => {
                let out_arr = a3 as *mut i64;
                unsafe {
                    for i in 0..5usize {
                        *out_arr.add(i) = 0x100 + (i as i64);
                    }
                }
                42
            }
            crate::syscall::SYS_SOCKET => 105,
            crate::syscall::SYS_BIND | crate::syscall::SYS_LISTEN => 0,
            crate::syscall::SYS_CONNECT => {
                assert_eq!(a3, 16);
                let sa = a2 as *const u8;
                let port = unsafe { u16::from_be_bytes([*sa.add(2), *sa.add(3)]) };
                let ip =
                    unsafe { u32::from_be_bytes([*sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7)]) };
                CONNECT_PORT_SEEN.store(port as i64, Ordering::Release);
                CONNECT_IP_SEEN.store(ip as i64, Ordering::Release);
                0
            }
            _ => 0,
        }
    }

    #[test]
    fn test_ssot_constants_and_syscall_abi_for_pipe_ipc_bind_and_connect() {
        assert_eq!(
            crate::ioring::MEM_IORING_SQ_TABLE,
            libhr_common::MEM_IORING_SQ_TABLE
        );
        assert_eq!(
            crate::ioring::MEM_IORING_CQ_TABLE,
            libhr_common::MEM_IORING_CQ_TABLE
        );
        assert_eq!(crate::file::FS_MSG_OPEN, 101);
        assert_eq!(crate::file::FS_MSG_READ, 102);
        assert_eq!(crate::file::FS_MSG_WRITE, 103);
        assert_eq!(crate::file::FS_MSG_CLOSE, 104);
        assert_eq!(crate::file::FS_MSG_STAT, 105);
        assert_eq!(crate::file::FS_MSG_FSTAT, 117);

        while MOCK_SYSCALL_LOCK.load(Ordering::Relaxed)
            || MOCK_SYSCALL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        MOCK_SYSCALL_FN.store(
            mock_kernel_syscall as MockSyscallFn as usize,
            Ordering::Release,
        );

        unsafe {
            let mut rfd = -1i32;
            let mut wfd = -1i32;
            assert_eq!(crate::ipc::hr_user_pipe(&mut rfd, &mut wfd), 0);
            assert_eq!((rfd, wfd), (7, 8));
            assert_eq!(LAST_NR.load(Ordering::Acquire), crate::syscall::SYS_PIPE);
            assert_eq!(LAST_A2.load(Ordering::Acquire), 0);

            let mut ipc_words = [0i64; 5];
            let sender = hr_ipc_recv(9, ipc_words.as_mut_ptr().cast::<u8>(), 40);
            assert_eq!(sender, 42);
            assert_eq!(LAST_A1.load(Ordering::Acquire), 9);
            assert_eq!(LAST_A2.load(Ordering::Acquire), 0);
            assert_eq!(ipc_words, [0x100, 0x101, 0x102, 0x103, 0x104]);

            assert_eq!(crate::net::hr_user_bind(105, 0, 8080), 0);
            assert_eq!(LAST_NR.load(Ordering::Acquire), crate::syscall::SYS_BIND);
            assert_eq!(LAST_A1.load(Ordering::Acquire), 105);
            assert_eq!(LAST_A2.load(Ordering::Acquire), 8080);

            assert_eq!(hr_tcp_connect(0x7f00_0001, 8443), 105);
            assert_eq!(CONNECT_PORT_SEEN.load(Ordering::Acquire), 8443);
            assert_eq!(CONNECT_IP_SEEN.load(Ordering::Acquire), 0x7f00_0001);
        }

        MOCK_SYSCALL_FN.store(0, Ordering::Release);
        MOCK_SYSCALL_LOCK.store(false, Ordering::Release);
    }
}
