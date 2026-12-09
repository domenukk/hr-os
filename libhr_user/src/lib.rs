//! HR-Lang userspace runtime library.
//!
//! Wraps all kernel syscalls as `#[no_mangle] extern "C"` functions
//! for FFI linkage with compiled HR-Lang programs.

#![cfg_attr(not(target_os = "linux"), no_std)]

extern crate alloc;

pub mod allocator;
pub mod arch;
pub mod console;
pub mod file;
pub mod gpu;
pub mod gui;
pub mod ioring;
pub mod ipc;
pub mod malloc;
pub mod net;
pub mod process;
pub mod runtime;
pub mod sync;
pub mod syscall;
pub mod thread;
pub mod vmo;

/// Panic handler for bare-metal targets. Loops forever.
/// When target_os = "linux", std provides its own panic handler.
#[cfg(not(target_os = "linux"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
