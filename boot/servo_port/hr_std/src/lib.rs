//! HR-OS standard library shim for Servo.
//!
//! Provides enough of Rust's `std` library semantics to build Servo against
//! the x86_64-hros bare-metal target. This is NOT a full std implementation —
//! it provides only what Servo needs.
//!
//! ## What is implemented vs stubbed
//!
//! **Implemented** (functional):
//! - `io` — Read/Write/BufRead/Seek/Cursor/BufReader/BufWriter/stdout/stderr
//! - `fs` — File open/read/write via kernel syscalls
//! - `thread` — spawn/yield/sleep via kernel primitives
//! - `sync` — Mutex/RwLock/Condvar/Once/Barrier/mpsc (spin-lock based)
//! - `time` — Instant/Duration/SystemTime via kernel tick counter
//! - `collections` — HashMap/HashSet (hashbrown) + BTreeMap/BTreeSet (alloc)
//! - `error` — Error trait (not in core, implemented here)
//! - `process` — exit/abort/id via kernel syscalls
//!
//! **Stubbed** (return errors or no-ops):
//! - `net` — empty module, Servo uses resource threads for networking
//! - `env` — returns NotPresent / hardcoded paths
//! - `panic` — catch_unwind runs closure directly (no unwinding)
//! - `fs::metadata`, `fs::create` — return errors

#![no_std]

extern crate alloc as alloc_crate;
pub use core::{
    any, arch, array, ascii, assert, assert_eq, assert_ne, cell, cfg, char, clone, cmp, column,
    compile_error, concat, convert, debug_assert, debug_assert_eq, debug_assert_ne, default, file,
    format_args, future, hash, hint, include, include_bytes, include_str, iter, line, marker,
    matches, mem, module_path, num, ops, option, option_env, pin, ptr, result, stringify, todo,
    unimplemented, unreachable, write, writeln,
};

pub use alloc_crate::{alloc, borrow, boxed, fmt, format, rc, slice, str, string, task, vec};

/// Error handling traits — `std::error::Error` is NOT in core.
pub mod error {
    use alloc_crate::{boxed::Box, string::String};

    /// The `Error` trait for std-compatible error handling.
    ///
    /// This must be defined here because `core` does not include it.
    pub trait Error: core::fmt::Debug + core::fmt::Display {
        /// The lower-level source of this error, if any.
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            None
        }

        /// Deprecated, use `source()` instead.
        fn cause(&self) -> Option<&dyn Error> {
            self.source()
        }

        /// Provide a short description of the error.
        fn description(&self) -> &str {
            "(no description)"
        }
    }

    impl Error for alloc_crate::string::FromUtf8Error {}
    impl Error for core::str::Utf8Error {}
    impl Error for core::num::ParseIntError {}
    impl Error for core::num::ParseFloatError {}
    impl Error for core::fmt::Error {}
    impl Error for core::convert::Infallible {}
    impl Error for alloc_crate::collections::TryReserveError {}

    impl Error for Box<dyn Error> {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            (**self).source()
        }
    }

    impl Error for Box<dyn Error + Send> {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            (**self).source()
        }
    }

    impl Error for Box<dyn Error + Send + Sync> {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            (**self).source()
        }
    }

    impl Error for String {
        fn description(&self) -> &str {
            self.as_str()
        }
    }

    impl<'a> Error for &'a str {
        fn description(&self) -> &str {
            self
        }
    }

    impl From<alloc_crate::string::String> for Box<dyn Error> {
        fn from(s: alloc_crate::string::String) -> Self {
            Box::new(s)
        }
    }

    impl From<alloc_crate::string::String> for Box<dyn Error + Send + Sync> {
        fn from(s: alloc_crate::string::String) -> Self {
            Box::new(s)
        }
    }

    impl<'a> From<&'a str> for Box<dyn Error> {
        fn from(s: &'a str) -> Self {
            Box::new(alloc_crate::string::String::from(s))
        }
    }

    impl<'a> From<&'a str> for Box<dyn Error + Send + Sync> {
        fn from(s: &'a str) -> Self {
            Box::new(alloc_crate::string::String::from(s))
        }
    }
}

// Re-export alloc collections as std expects them
pub mod collections {
    pub use alloc_crate::collections::*;
    // Servo uses HashMap extensively — provide via hashbrown
    pub use hashbrown::{HashMap, HashSet};

    // Expose hash_map/hash_set submodules for `use std::collections::hash_map::*`
    pub mod hash_map {
        pub use hashbrown::hash_map::*;
    }
    pub mod hash_set {
        pub use hashbrown::hash_set::*;
    }
}

pub mod io_fs;
pub mod sys_mods;
pub mod thread_sync;
pub use io_fs::{fs, io, os};
pub use sys_mods::{env, ffi, net, path, process, time};
pub use thread_sync::{sync, thread};

pub mod panic {
    pub use core::panic::*;

    use alloc_crate::boxed::Box;

    /// Invokes a closure, capturing any panic.
    ///
    /// Stub: since HR-OS uses `panic = "abort"`, panics always abort.
    /// This simply runs the closure directly — no actual unwinding occurs.
    pub fn catch_unwind<F: FnOnce() -> R + core::panic::UnwindSafe, R>(
        f: F,
    ) -> Result<R, Box<dyn core::any::Any + Send>> {
        Ok(f())
    }

    /// Resume unwinding.
    ///
    /// Stub: always aborts since there's no unwinding support.
    pub fn resume_unwind(_payload: Box<dyn core::any::Any + Send>) -> ! {
        crate::process::abort()
    }

    /// Set the panic hook.
    ///
    /// Stub: does nothing since panics abort.
    pub fn set_hook(_hook: Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>) {
        // No-op: panics abort on HR-OS
    }

    /// Take the currently registered panic hook.
    ///
    /// Stub: returns a no-op hook.
    pub fn take_hook() -> Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static> {
        Box::new(|_| {})
    }

    /// Information about a panic — alias for `PanicInfo`.
    pub type PanicHookInfo<'a> = core::panic::PanicInfo<'a>;

    /// Marker trait for types safe to use in `catch_unwind`.
    ///
    /// Auto-implemented for all types since we don't unwind.
    pub use core::panic::UnwindSafe;
    pub use core::panic::{AssertUnwindSafe, RefUnwindSafe};
}

pub mod backtrace {
    //! Stub backtrace support. No unwinding on HR-OS.

    /// Backtrace capture status.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum BacktraceStatus {
        Unsupported,
        Disabled,
        Captured,
    }

    /// A captured backtrace (stub: always empty).
    #[derive(Debug)]
    pub struct Backtrace {
        _priv: (),
    }

    impl Backtrace {
        /// Capture a backtrace. Stub: returns empty.
        pub fn capture() -> Self {
            Self { _priv: () }
        }

        /// Force-capture a backtrace. Stub: returns empty.
        pub fn force_capture() -> Self {
            Self { _priv: () }
        }

        /// Always returns `Unsupported`.
        pub fn status(&self) -> BacktraceStatus {
            BacktraceStatus::Unsupported
        }

        /// Create a disabled (empty) backtrace.
        pub const fn disabled() -> Self {
            Self { _priv: () }
        }
    }

    impl core::fmt::Display for Backtrace {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "<backtrace unsupported on HR-OS>")
        }
    }
}

pub mod prelude {
    //! The standard library prelude.
    pub mod v1 {
        pub use core::prelude::v1::*;

        pub use alloc_crate::{
            borrow::ToOwned,
            boxed::Box,
            format,
            string::{String, ToString},
            vec,
            vec::Vec,
        };
    }

    pub mod rust_2021 {
        pub use core::prelude::rust_2021::*;

        pub use super::v1::*;
    }

    pub mod rust_2024 {
        pub use super::v1::*;
    }
}

/// Internal helper invoked by [`println!`] / [`print!`].
#[doc(hidden)]
pub fn _print(s: &str) {
    unsafe {
        libhr_user::console::hr_user_print_bytes(s.as_ptr(), s.len() as i64);
    }
}

/// Macro replacements
#[macro_export]
macro_rules! println {
    () => { $crate::_print("\n") };
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let mut buf = $crate::string::String::new();
        if let Err(_fmt_err) = write!(buf, $($arg)*) {
            buf.push_str("<fmt error>");
        }
        buf.push('\n');
        $crate::_print(&buf);
    }};
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let mut buf = $crate::string::String::new();
        if let Err(_fmt_err) = write!(buf, $($arg)*) {
            buf.push_str("<fmt error>");
        }
        $crate::_print(&buf);
    }};
}

#[macro_export]
macro_rules! eprintln {
    () => { $crate::println!() };
    ($($arg:tt)*) => { $crate::println!($($arg)*) };
}

#[macro_export]
macro_rules! eprint {
    ($($arg:tt)*) => { $crate::print!($($arg)*) };
}
