//! HR-OS Bare-Metal Runtime (`#![no_std]`).

#![no_std]
#![cfg_attr(target_os = "none", feature(alloc_error_handler, linkage))]

extern crate alloc;

pub mod allocator;
mod boot;
pub mod c_runtime;
pub mod cit_platform;
pub mod cpu_local;
pub mod fb_blend;
pub mod fb_damage;
pub mod font8x16;
pub mod framebuffer;
#[cfg(target_arch = "x86_64")]
pub mod gdt;
pub mod hw_io;
#[cfg(target_arch = "x86_64")]
pub mod interrupts;
#[cfg(target_arch = "aarch64")]
pub mod interrupts_aarch64;
#[cfg(target_arch = "x86_64")]
pub mod mouse;
pub mod net;
pub mod paging;
pub mod platform;
pub mod rizz;
pub mod runtime_types;
#[cfg(target_arch = "x86_64")]
pub mod scancodes;
pub mod signal_aarch64;
pub mod symbols;
pub mod udp;
pub mod virtio_blk_pci;
pub mod virtio_gpu;
pub mod virtio_vsock;

#[cfg(target_os = "none")]
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg_attr(not(test), global_allocator)]
pub static ALLOCATOR: allocator::HrAllocator = allocator::HrAllocator;

/// Converts a synchronized static const pointer into a shared reference without triggering
/// `static_mut_refs` or `clippy::deref_addrof`.
///
/// # Safety
/// Caller must ensure `ptr` is valid, aligned, initialized, and free of concurrent mutable aliases.
#[inline]
pub(crate) unsafe fn static_ref<'a, T>(ptr: *const T) -> &'a T {
    &*ptr
}

/// Converts a synchronized static mut pointer into an exclusive reference without triggering
/// `static_mut_refs` or `clippy::deref_addrof`.
///
/// # Safety
/// Caller must ensure `ptr` is valid, aligned, initialized, and exclusively locked for `'a`.
#[inline]
pub(crate) unsafe fn static_mut<'a, T>(ptr: *mut T) -> &'a mut T {
    &mut *ptr
}

pub use cit_platform::{hr_cit_compile_and_run, hr_cit_selftest};
// --- Re-export compiler codegen parity and hardware microkernel FFI primitives ---
pub use cpu_local::{
    hr_cpu_security_flags, hr_get_current_pid, hr_get_ring3_abi_mode, hr_get_user_fs_base,
    hr_hw_entropy_u64, hr_hw_fence, hr_log_security_posture, hr_register_irq_hook,
    hr_set_current_pid, hr_set_ring3_abi_mode, hr_set_user_fs_base, hr_smap_clac, hr_smap_stac,
    hr_syscall_entry_dispatch, CpuLocal,
};
pub use paging::{
    hr_copy_from_user, hr_copy_to_user, hr_frame_ref_dec, hr_frame_ref_inc, hr_ring3_run_blob,
    hr_ring3_run_elf,
};
pub use runtime_types::{
    hr_array_from_ints, hr_array_try_pop_int, hr_int_array_slice, hr_thread_will_spawn, HrIntSlice,
    HrTaggedResult,
};

// --- Cranelift Compiler re-export ---
extern crate hr_codegen_cl;
pub use hr_codegen_cl::*;

// --- WebAssembly JIT + WASI Runtime ---
extern crate hr_wasm;

// --- Servo Page Render FFI ---
extern "C" {
    pub fn hr_servo_render_page(
        html_ptr: *const u8,
        html_len: usize,
        fb_ptr: *mut u8,
        fb_width: i64,
        fb_height: i64,
        fb_pitch: i64,
    ) -> i64;
}

// ─── Runtime Lifecycle ──────────────────────────────────────────────────────

extern "C" {
    static __init_array_start: u8;
    static __init_array_end: u8;
}

static RUNTIME_INIT_DONE: AtomicBool = AtomicBool::new(false);
#[cfg(all(target_os = "none", not(test)))]
static KERNEL_TABLES_ZEROED: AtomicBool = AtomicBool::new(false);

/// Zeroes `[KERNEL_TABLE_WINDOW_START..KERNEL_TABLE_WINDOW_END)` (`[8 MiB..26 MiB)`, translated on
/// `aarch64`) strictly once during early boot before `hr_idt_init()` enables IRQs.
/// Prevents stale non-zero UEFI/OVMF or real-hardware RAM from causing `#PF` on early timer IRQs.
#[cfg(all(target_os = "none", not(test)))]
unsafe fn zero_kernel_table_window_once() {
    if KERNEL_TABLES_ZEROED.swap(true, Ordering::AcqRel) {
        return;
    }
    let start =
        hw_io::translate_addr(libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_START as i64);
    let len = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_END
        - libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_START;
    core::ptr::write_bytes(start as *mut u8, 0, len);
}

unsafe fn run_init_array_once(
    done_flag: &AtomicBool,
    mut ptr: *const Option<extern "C" fn()>,
    end: *const Option<extern "C" fn()>,
) -> bool {
    if done_flag.swap(true, Ordering::AcqRel) {
        return false;
    }
    while ptr < end {
        if let Some(func) = *ptr {
            func();
        }
        ptr = ptr.add(1);
    }
    true
}

#[no_mangle]
pub extern "C" fn hr_runtime_init() {
    unsafe {
        #[cfg(all(target_os = "none", not(test)))]
        zero_kernel_table_window_once();

        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        crate::interrupts_aarch64::install_early_vbar_el1();

        let ptr = core::ptr::addr_of!(__init_array_start) as *const Option<extern "C" fn()>;
        let end = core::ptr::addr_of!(__init_array_end) as *const Option<extern "C" fn()>;
        if run_init_array_once(&RUNTIME_INIT_DONE, ptr, end) {
            cit_platform::ensure_cit_platform_registered();
            #[cfg(target_arch = "x86_64")]
            crate::interrupts::serial_print_str(b"[init_array complete]\r\n");
        }
    }
}

#[no_mangle]
pub extern "C" fn hr_runtime_cleanup() {}

// ─── Panic and Alloc Error Handlers ─────────────────────────────────────────

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let msg = b"\r\n!!! KERNEL PANIC !!!\r\n";
    for &b in msg {
        hw_io::serial_putchar(b);
    }
    if let Some(loc) = info.location() {
        let file = loc.file().as_bytes();
        let line = loc.line();
        for &b in file {
            hw_io::serial_putchar(b);
        }
        hw_io::serial_putchar(b':');
        let mut buf = [0u8; 10];
        let mut n = line;
        let mut i = 0;
        if n == 0 {
            hw_io::serial_putchar(b'0');
        } else {
            while n > 0 {
                buf[i] = b'0' + (n % 10) as u8;
                n /= 10;
                i += 1;
            }
            while i > 0 {
                i -= 1;
                hw_io::serial_putchar(buf[i]);
            }
        }
        hw_io::serial_putchar(b'\r');
        hw_io::serial_putchar(b'\n');
    }
    hw_io::halt_loop()
}

#[no_mangle]
pub extern "C" fn hr_zero_div_panic() -> ! {
    let msg = b"\r\n!!! DIVISION BY ZERO PANIC !!!\r\n";
    for &b in msg {
        hw_io::serial_putchar(b);
    }
    hw_io::halt_loop()
}

#[cfg(target_os = "none")]
#[alloc_error_handler]
fn alloc_error_handler(layout: core::alloc::Layout) -> ! {
    let msg = b"\r\n!!! ALLOC ERROR size=";
    for &b in msg {
        hw_io::serial_putchar(b);
    }
    let mut n = layout.size();
    if n == 0 {
        hw_io::serial_putchar(b'0');
    } else {
        let mut buf = [0u8; 20];
        let mut i = 0;
        while n > 0 {
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            i += 1;
        }
        while i > 0 {
            i -= 1;
            hw_io::serial_putchar(buf[i]);
        }
    }
    let msg2 = b" !!!\r\n";
    for &b in msg2 {
        hw_io::serial_putchar(b);
    }
    hw_io::halt_loop()
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static INIT_CTOR_CALLS: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn sample_init_ctor_a() {
        INIT_CTOR_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn sample_init_ctor_b() {
        INIT_CTOR_CALLS.fetch_add(10, Ordering::SeqCst);
    }

    #[test]
    fn test_hr_runtime_init_atomic_single_run_idempotency() {
        INIT_CTOR_CALLS.store(0, Ordering::SeqCst);
        let guard = AtomicBool::new(false);
        let table: [Option<extern "C" fn()>; 3] =
            [Some(sample_init_ctor_a), None, Some(sample_init_ctor_b)];
        unsafe {
            assert!(super::run_init_array_once(
                &guard,
                table.as_ptr(),
                table.as_ptr().add(table.len())
            ));
            assert!(!super::run_init_array_once(
                &guard,
                table.as_ptr(),
                table.as_ptr().add(table.len())
            ));
        }
        assert_eq!(
            INIT_CTOR_CALLS.load(Ordering::SeqCst),
            11,
            ".init_array constructors must execute once even if hr_runtime_init is called twice"
        );
    }
}
