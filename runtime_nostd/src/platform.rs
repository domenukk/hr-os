//! Platform shim for hr_wasm running inside HR-OS kernel.
//!
//! Provides the `hr_platform_*` extern "C" functions that hr_wasm expects.
//! These bridge WASI host functions to actual kernel primitives:
//! - Serial I/O via COM1 (0x3F8)
//! - stdout/stderr → serial console
//! - TCP via loopback ring buffers or E1000
//! - Timing via RDTSC
//! - Random via RDRAND with TSC fallback
//! - proc_exit via longjmp back to run_wasm

use crate::{
    hw_io::{print_num_serial, serial_putchar},
    net::{
        alloc_socket_slot, hr_tcp_accept, hr_tcp_close, hr_tcp_connect_fd, hr_tcp_recv,
        hr_tcp_send, write_u32, ERRNO_EBADF, MEM_SOCKET_TABLE, SOCKET_ENTRY_SIZE, SOCKET_FD_BASE,
        SOCK_STATE_BOUND, SOCK_STATE_CREATED, SOCK_STATE_LISTEN,
    },
};

// ── Serial I/O ──────────────────────────────────────────────────────────────

/// Write bytes to serial port (COM1 = 0x3F8).
///
/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_serial_write(buf: *const u8, len: usize) {
    if buf.is_null() || len == 0 {
        return;
    }
    for i in 0..len {
        serial_putchar(*buf.add(i));
    }
}

/// Read from serial port — non-blocking, returns 0 if no data.
///
/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_serial_read(buf: *mut u8, max_len: usize) -> usize {
    if buf.is_null() || max_len == 0 {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut count = 0usize;
        while count < max_len {
            let status: u8;
            core::arch::asm!(
                "in al, dx",
                in("dx") 0x3FDu16,
                out("al") status,
                options(nomem, nostack),
            );
            if status & 0x01 == 0 {
                break; // No data available
            }
            let byte: u8;
            core::arch::asm!(
                "in al, dx",
                in("dx") 0x3F8u16,
                out("al") byte,
                options(nomem, nostack),
            );
            *buf.add(count) = byte;
            count += 1;
        }
        count
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut count = 0usize;
        let uart_fr = crate::hw_io::serial_and_arch::PL011_UARTFR_ADDR as *const u32;
        let uart_dr = crate::hw_io::serial_and_arch::PL011_UARTDR_ADDR as *const u32;
        while count < max_len {
            if core::ptr::read_volatile(uart_fr) & crate::hw_io::serial_and_arch::PL011_FR_RXFE != 0
            {
                break; // RXFE (receive FIFO empty)
            }
            *buf.add(count) = (core::ptr::read_volatile(uart_dr) & 0xFF) as u8;
            count += 1;
        }
        count
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

const STDOUT_FD: i32 = 1;
const STDERR_FD: i32 = 2;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_ESPIPE: i64 = -29;

// ── File descriptor operations ──────────────────────────────────────────────

/// Write to file descriptor. fd 1/2 go to serial console; socket FDs route to TCP.
///
/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_fd_write(fd: i32, buf: *const u8, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return crate::net::ERRNO_EFAULT;
    }
    if fd == STDOUT_FD || fd == STDERR_FD {
        for i in 0..len {
            serial_putchar(*buf.add(i));
        }
        return len as i64;
    }
    if i64::from(fd) >= SOCKET_FD_BASE {
        return hr_tcp_send(i64::from(fd), buf as i64, len as i64);
    }
    ERRNO_EBADF
}

/// Read from file descriptor — socket FDs route to TCP; stdin returns 0 in kernel mode.
///
/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_fd_read(fd: i32, buf: *mut u8, max_len: usize) -> i64 {
    if max_len == 0 {
        return 0;
    }
    if buf.is_null() {
        return crate::net::ERRNO_EFAULT;
    }
    if i64::from(fd) >= SOCKET_FD_BASE {
        return hr_tcp_recv(i64::from(fd), buf as i64, max_len as i64);
    }
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_fd_close(fd: i32) -> i64 {
    if crate::udp::is_udp_fd(fd) {
        return crate::udp::udp_close(fd);
    }
    if i64::from(fd) >= SOCKET_FD_BASE {
        return hr_tcp_close(i64::from(fd));
    }
    0
}

#[no_mangle]
pub extern "C" fn hr_platform_fd_seek(_fd: i32, _offset: i64, _whence: i32) -> i64 {
    ERRNO_ESPIPE
}

#[no_mangle]
pub extern "C" fn hr_platform_fd_filestat(_fd: i32, _size_out: *mut u64) -> i32 {
    -1
}

#[no_mangle]
pub extern "C" fn hr_platform_path_open(_path: *const u8) -> i64 {
    ERRNO_ENOENT
}

// ── Timing ──────────────────────────────────────────────────────────────────

/// Monotonic clock via `RDTSC` on `x86_64` and `CNTVCT_EL0`/`CNTFRQ_EL0` (nanoseconds) on `aarch64`.
#[no_mangle]
pub extern "C" fn hr_platform_clock_monotonic() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32;
        let hi: u32;
        unsafe {
            core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        const NS_PER_SEC: u64 = 1_000_000_000;
        let ticks: u64;
        let freq_raw: u64;
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) ticks,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) freq_raw,
                options(nomem, nostack, preserves_flags)
            );
        }
        let freq = if freq_raw == 0 { 62_500_000 } else { freq_raw };
        let secs = ticks / freq;
        let rem = ticks % freq;
        let sub_ns = ((rem as u128) * (NS_PER_SEC as u128) / (freq as u128)) as u64;
        secs.saturating_mul(NS_PER_SEC).saturating_add(sub_ns)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

// ── Random ──────────────────────────────────────────────────────────────────

/// Fills `[buf, buf + len)` with cryptographic 20-round ChaCha20 bytes seeded from hardware
/// entropy ([`crate::cpu_local::hr_hw_entropy_u64`]) on both `x86_64` and `aarch64`.
///
/// # Safety
/// When `len > 0` and `buf` is non-null, `buf` must be valid for `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_random(buf: *mut u8, len: usize) -> usize {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let dst = core::slice::from_raw_parts_mut(buf, len);
    crate::cpu_local::fill_csprng_bytes(dst);
    len
}

// ── Process lifecycle ───────────────────────────────────────────────────────

/// Exit the WASM process. Uses longjmp to return control to run_wasm().
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_exit(code: i32) -> ! {
    let task_ctx = hr_wasm::runtime::get_active_task_context();
    if !task_ctx.is_null() && !(*task_ctx).wasi_ctx.is_null() {
        (*(*task_ctx).wasi_ctx).exit_code = code;
        (*(*task_ctx).wasi_ctx).exited = true;
    }
    let jump_val = if code == 0 { 1 } else { i64::from(code) };
    // longjmp back to the setjmp in run_wasm — jump_val must be non-zero so setjmp takes the exit branch
    hr_wasm::runtime::wasm_longjmp(
        core::ptr::addr_of!(hr_wasm::runtime::PROC_EXIT_JMP_BUF),
        jump_val,
    );
}

// ── Debug output ────────────────────────────────────────────────────────────

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_debug(msg: *const u8, len: usize) {
    if msg.is_null() || len == 0 {
        return;
    }
    for i in 0..len {
        serial_putchar(*msg.add(i));
    }
}

#[no_mangle]
pub extern "C" fn hr_platform_debug_num(val: i64) {
    print_num_serial(val);
}

// ── TCP socket operations ───────────────────────────────────────────────────
// These bridge WASI socket calls to the kernel's TCP stack (E1000 + loopback).

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_socket_create() -> i64 {
    let sk_idx = match alloc_socket_slot() {
        Ok(idx) => idx,
        Err(err) => return err,
    };
    let sk_base = MEM_SOCKET_TABLE + sk_idx * SOCKET_ENTRY_SIZE;
    write_u32(sk_base, SOCK_STATE_CREATED);
    write_u32(sk_base + 4, 0); // TCP
    SOCKET_FD_BASE + sk_idx as i64
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_bind(fd: i32, _addr: u32, port: u16) -> i64 {
    let Some(idx) = crate::net::socket_slot_from_fd(i64::from(fd)) else {
        return ERRNO_EBADF;
    };
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    write_u32(base + 8, u32::from(port));
    write_u32(base, SOCK_STATE_BOUND);
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_listen(fd: i32, _backlog: i32) -> i64 {
    let Some(idx) = crate::net::socket_slot_from_fd(i64::from(fd)) else {
        return ERRNO_EBADF;
    };
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    write_u32(base, SOCK_STATE_LISTEN);
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_accept(fd: i32) -> i64 {
    hr_tcp_accept(i64::from(fd))
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_connect(fd: i32, _addr: u32, port: u16) -> i64 {
    // Connect the caller's pre-created socket FD via loopback
    hr_tcp_connect_fd(i64::from(fd), i64::from(port))
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_send(fd: i32, buf: *const u8, len: usize) -> i64 {
    hr_tcp_send(i64::from(fd), buf as i64, len as i64)
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_tcp_recv(fd: i32, buf: *mut u8, len: usize) -> i64 {
    hr_tcp_recv(i64::from(fd), buf as i64, len as i64)
}

// ── UDP socket operations (kernel loopback datagram queue) ──────────────────

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_udp_socket_create() -> i64 {
    crate::udp::udp_socket_create()
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_udp_bind(fd: i32, addr: u32, port: u16) -> i64 {
    crate::udp::udp_bind(fd, addr, port)
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_udp_sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    addr: u32,
    port: u16,
) -> i64 {
    crate::udp::udp_sendto(fd, buf, len, addr, port)
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_platform_udp_recvfrom(fd: i32, buf: *mut u8, max_len: usize) -> i64 {
    crate::udp::udp_recvfrom(fd, buf, max_len)
}

// ── Heap usage ──────────────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn hr_platform_heap_used() -> usize {
    unsafe { crate::allocator::hr_alloc_used() }.max(0) as usize
}

// ── Host FFI shims (for HostConsole / HostPlatform / HostNet in kernel) ─────

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_write_byte(byte: i64) {
    serial_putchar(byte as u8);
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_host_write_str(msg: *const u8) {
    if !msg.is_null() {
        let mut p = msg;
        while *p != 0 {
            serial_putchar(*p);
            p = p.add(1);
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_read_byte() -> i64 {
    let mut b: u8 = 0;
    if hr_platform_serial_read(&mut b, 1) > 0 {
        b as i64
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn hr_host_flush() {}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_get_ticks() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack),
        );
        (((hi as u64) << 32) | (lo as u64)) as i64
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ticks: u64;
        core::arch::asm!(
            "mrs {}, cntvct_el0",
            out(reg) ticks,
            options(nomem, nostack),
        );
        ticks as i64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_poll_key() -> i64 {
    let mut b: u8 = 0;
    if hr_platform_serial_read(&mut b, 1) > 0 {
        b as i64
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn hr_host_key_to_ascii(sc: i64) -> i64 {
    sc
}

#[no_mangle]
pub extern "C" fn hr_host_platform_info(_info_type: i64) -> i64 {
    1
}

#[no_mangle]
pub extern "C" fn hr_host_net_init(port: i64) -> i64 {
    port
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_host_net_send(_pkt_addr: i64, pkt_len: i64) -> i64 {
    pkt_len
}

#[no_mangle]
pub extern "C" fn hr_host_net_recv(_out_buf_addr: i64) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hr_host_net_poll() -> i64 {
    0
}
