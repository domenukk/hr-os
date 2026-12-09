//! Userspace thread management.

use crate::syscall::{
    syscall0, syscall1, syscall2, SYS_THREAD_CREATE, SYS_THREAD_EXIT, SYS_THREAD_JOIN,
};

/// Create a new thread.
///
/// `entry` is the entry point function, which takes one `i64` argument.
/// `arg` is the argument passed to the entry point.
/// Returns the thread ID (positive) on success, or a negative error code.
///
/// # Safety
/// `entry` and `arg` must remain valid and thread-safe for the lifetime of the spawned thread.
#[no_mangle]
pub unsafe extern "C" fn hr_user_thread_create(entry: extern "C" fn(i64), arg: i64) -> i64 {
    syscall2(SYS_THREAD_CREATE, entry as usize as i64, arg)
}

/// Join a thread, blocking until it exits.
///
/// Returns 0 on success, or a negative error code.
///
/// # Safety
/// `tid` must identify a joinable thread in the current HR-OS process.
#[no_mangle]
pub unsafe extern "C" fn hr_user_thread_join(tid: i64) -> i64 {
    syscall1(SYS_THREAD_JOIN, tid)
}

/// Exit the current thread.
///
/// Returns the exit code to the joining thread.
///
/// # Safety
/// Terminates the calling thread immediately without running stack destructors.
#[no_mangle]
pub unsafe extern "C" fn hr_user_thread_exit(code: i64) -> ! {
    syscall1(SYS_THREAD_EXIT, code);
    // Should never return, but loop just in case
    loop {
        core::hint::spin_loop();
    }
}

/// Higher-level thread spawn: wraps a closure into a thread.
///
/// Returns the thread ID on success, or a negative error code.
pub fn spawn<F>(f: F) -> i64
where
    F: FnOnce() + Send + 'static,
{
    // Box the closure and leak it — the thread entry will re-box and drop it
    let boxed = alloc::boxed::Box::new(f);
    let raw = alloc::boxed::Box::into_raw(boxed);

    extern "C" fn thread_entry<F: FnOnce() + Send + 'static>(arg: i64) {
        unsafe {
            let f = alloc::boxed::Box::from_raw(arg as *mut F);
            f();
            syscall0(SYS_THREAD_EXIT);
        }
    }

    unsafe { hr_user_thread_create(thread_entry::<F>, raw as i64) }
}
