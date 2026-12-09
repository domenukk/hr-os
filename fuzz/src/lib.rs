//! Coverage-guided `LibAFL` (`0.16.1`) binary fuzzing library for HR-OS `exfat_drv`
//! and `url_security`.

extern crate alloc;

pub mod exfat_drv;
pub mod exfat_fuzz;
pub mod url_security;
pub mod url_security_fuzz;

use std::{
    cell::UnsafeCell,
    sync::{
        atomic::{compiler_fence, Ordering},
        Mutex, OnceLock,
    },
};

use libafl::{feedbacks::MapFeedbackMetadata, observers::StdMapObserver, HasNamedMetadata};
use serde::{Deserialize, Serialize};
pub use url_security_fuzz::{build_url_security_seeds, run_url_security_fuzzer};

pub const COV_MAP_SIZE: usize = 65_536;
pub const FUZZ_ITERS_ENV: &str = "FUZZ_ITERS";

/// Active 64 KiB edge-map base written only under [`inprocess_fuzzer_lock`] and read
/// lock-free without function calls inside [`__sanitizer_cov_trace_pc_guard`] (preventing
/// unoptimized `sancov-module` builds from recursing through instrumented `core::sync::atomic`
/// helper calls).
static mut ACTIVE_SANCOV_MAP_PTR: *mut u8 = core::ptr::null_mut();
/// Monotonic guard-ID allocator incremented during single-threaded `.init_array` module startup.
static mut NEXT_SANCOV_GUARD_ID: u32 = 1;

/// LLVM `SanitizerCoverage`
/// (`RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard"`
/// with `--target <host-triple>` so build scripts/proc-macros remain uninstrumented)
/// initializer assigning unique non-zero guard indices into the 64 KiB `LibAFL` edge map.
///
/// # Safety
/// `start` and `stop` must form a valid mutable slice of `u32` guard slots emitted by LLVM.
#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(start: *mut u32, stop: *mut u32) {
    let mut cur = start as usize;
    let end = stop as usize;
    if cur == 0 || end == 0 || cur >= end {
        return;
    }
    let id_ptr = &raw mut NEXT_SANCOV_GUARD_ID;
    while cur < end {
        let id = unsafe { *id_ptr };
        unsafe { *id_ptr = id.wrapping_add(1) };
        let mapped = ((id as usize) % (COV_MAP_SIZE - 1)) + 1;
        unsafe { *(cur as *mut u32) = mapped as u32 };
        cur += 4;
    }
}

/// LLVM `SanitizerCoverage` per-edge callback incrementing the active `CoverageBuffer` map slot.
///
/// Intentionally performs zero Rust library calls so `-C opt-level=0` `sancov-module` builds
/// cannot instrument any callee into re-entering `__sanitizer_cov_trace_pc_guard`.
///
/// # Safety
/// `guard` must point to a valid `u32` guard initialized by [`__sanitizer_cov_trace_pc_guard_init`].
#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    if (guard as usize) == 0 {
        return;
    }
    let idx = unsafe { *guard } as usize;
    if idx == 0 {
        return;
    }
    let map_addr = unsafe { ACTIVE_SANCOV_MAP_PTR } as usize;
    if map_addr == 0 {
        return;
    }
    let slot_idx = idx & (COV_MAP_SIZE - 1);
    let slot = (map_addr + slot_idx) as *mut u8;
    let cur = unsafe { *slot };
    if cur < u8::MAX {
        unsafe { *slot = cur + 1 };
    }
}

/// Returns the number of LLVM `SanitizerCoverage` edge guards registered in this binary (`0` on non-sancov builds).
#[must_use]
pub fn registered_sancov_guards() -> usize {
    // SAFETY: `NEXT_SANCOV_GUARD_ID` is initialized before `main()` by `.init_array` ctors.
    let next_id = unsafe { NEXT_SANCOV_GUARD_ID };
    next_id.saturating_sub(1) as usize
}

/// Summary metrics reported by an in-process `LibAFL` fuzzing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzRunStats {
    pub seed_count: usize,
    pub rounds: usize,
    pub executions: u64,
    pub corpus_size: usize,
    pub covered_edges: usize,
    pub objectives: usize,
    pub differential_checks: usize,
}

/// Process-wide lock serializing `LibAFL` `InProcessExecutor` instances that install
/// process-global `InProcessHooks` crash/timeout handlers (`GLOBAL_STATE`).
pub fn inprocess_fuzzer_lock() -> &'static Mutex<()> {
    static FUZZER_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    FUZZER_LOCK.get_or_init(|| Mutex::new(()))
}

/// Process-wide lock serializing access to targets with shared mutable static tables.
pub fn global_target_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Parses `FUZZ_ITERS` from the process environment, returning `default_iters` when unset.
pub fn parse_fuzz_iters_env(default_iters: usize) -> Result<usize, String> {
    match std::env::var(FUZZ_ITERS_ENV) {
        Ok(raw) => raw
            .trim()
            .parse::<usize>()
            .map_err(|err| format!("invalid {FUZZ_ITERS_ENV}={raw:?}: {err}")),
        Err(std::env::VarError::NotPresent) => Ok(default_iters),
        Err(std::env::VarError::NotUnicode(raw)) => {
            Err(format!("non-UTF-8 {FUZZ_ITERS_ENV}={raw:?}"))
        }
    }
}

/// Heap-pinned 8-bit software edge counter map paired with [`StdMapObserver`].
pub struct CoverageBuffer {
    cell: Box<UnsafeCell<[u8; COV_MAP_SIZE]>>,
}

impl Default for CoverageBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cell: Box::new(UnsafeCell::new([0u8; COV_MAP_SIZE])),
        }
    }

    /// Creates a [`StdMapObserver`] backed by this heap-pinned counter array.
    ///
    /// # Safety
    /// The caller must ensure no harness writes alias an active observer borrow;
    /// `InProcessExecutor` runs `pre_exec`, the harness closure, and feedback sequentially.
    #[must_use]
    pub unsafe fn make_observer(&self, name: &'static str) -> StdMapObserver<'_, u8, false> {
        let raw_ptr = self.cell.get().cast::<u8>();
        unsafe { StdMapObserver::from_mut_ptr(name, raw_ptr, COV_MAP_SIZE) }
    }

    #[must_use]
    pub fn recorder(&self) -> SoftwareEdgeRecorder {
        let ptr = self.cell.get().cast::<u8>();
        compiler_fence(Ordering::Release);
        // SAFETY: Serialized by `inprocess_fuzzer_lock` around each `InProcessExecutor` run.
        unsafe { ACTIVE_SANCOV_MAP_PTR = ptr };
        compiler_fence(Ordering::SeqCst);
        SoftwareEdgeRecorder {
            map_ptr: ptr,
            prev_loc: 0x5A5A,
            owns_sancov_bind: true,
        }
    }
}

/// AFL-style `(prev_loc >> 1) ^ loc` software edge transition recorder + active `SanitizerCoverage` map binder.
pub struct SoftwareEdgeRecorder {
    map_ptr: *mut u8,
    prev_loc: u16,
    owns_sancov_bind: bool,
}

impl Drop for SoftwareEdgeRecorder {
    fn drop(&mut self) {
        if self.owns_sancov_bind {
            compiler_fence(Ordering::Release);
            // SAFETY: Matches bind in `CoverageBuffer::recorder` under `inprocess_fuzzer_lock`.
            unsafe { ACTIVE_SANCOV_MAP_PTR = core::ptr::null_mut() };
            compiler_fence(Ordering::SeqCst);
        }
    }
}

impl SoftwareEdgeRecorder {
    #[must_use]
    pub const fn detached() -> Self {
        Self {
            map_ptr: core::ptr::null_mut(),
            prev_loc: 0,
            owns_sancov_bind: false,
        }
    }

    #[inline]
    pub fn record_loc(&mut self, loc: u16) {
        if self.map_ptr.is_null() {
            return;
        }
        let edge = (((self.prev_loc >> 1) ^ loc) as usize) & (COV_MAP_SIZE - 1);
        self.prev_loc = loc;
        unsafe {
            let slot = self.map_ptr.add(edge);
            *slot = (*slot).saturating_add(1);
        }
    }

    #[inline]
    pub fn record_bucket(&mut self, base: u16, value: usize) {
        let mixed = base.wrapping_add((value as u16).wrapping_mul(0x9E37));
        self.record_loc(mixed);
    }
}

/// Counts non-zero entries recorded in `LibAFL`'s `MapFeedbackMetadata<u8>`.
pub fn count_covered_edges<S: HasNamedMetadata>(state: &S) -> usize {
    state
        .named_metadata_map()
        .get_all::<MapFeedbackMetadata<u8>>()
        .and_then(|mut it| it.next())
        .map_or(0, |meta| {
            meta.history_map.iter().filter(|&&c| c != 0).count()
        })
}
