//! Bare-metal `#![no_std]` `cit` W^X JIT platform backend and cached HR-Lang kernel JIT
//! (`cit_platform`).
//!
//! Registers HR-OS's hardware W^X virtual-memory (`PML4[1]` / ARMv8-A Stage-1 `VMA_RESERVE_BASE`
//! via `mmap`/`mprotect`/`munmap`), SMP TLB shootdown, AArch64 I-cache maintenance, and monotonic
//! timer hooks with [`cit::register_bare_metal_exec_ops`]. Exposes:
//! - [`hr_cit_selftest`]: live bare-metal self-test verifying `cit::JitPageArena`, contiguous
//!   `VaWindow` + `HostPcMap`, forward-edge CFI (`CodePointerHandle`), `CompileCache`, and native
//!   execution returning `42` with zero leaked slabs.
//! - [`hr_cit_compile_and_run`]: compiles and caches HR-Lang source through `hr-codegen-cl` into
//!   bounded `64 KiB` guarded W^X `cit` slabs and executes the CFI-verified entry point natively.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::sync::atomic::{fence, AtomicU64, Ordering};

use cit::{
    register_bare_metal_exec_ops, BareMetalExecOps, CompileCache, ExecutableSlabSlot, FunctionKind,
    InitError, JitPageArena, Mutex, PageProt, TrapSiteRecord,
};

const HROS_PAGE_SIZE: usize = 4096;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_NORESERVE: i32 = 0x4000;
const MADV_DONTNEED: i32 = 4;
const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

const NS_PER_PIT_TICK: u64 = 10_000_000;
const CIT_ARENA_MAX_BYTES: usize = 16 * 1024 * 1024;
const CIT_SELFTEST_WINDOW_BYTES: usize = 256 * 1024;
const CIT_CACHE_SHARDS: usize = 4;
const CIT_CACHE_ENTRIES_PER_SHARD: usize = 16;
const CIT_CACHE_BYTES_PER_SHARD: usize = 256 * 1024;
const CIT_MAX_SRC_BYTES: usize = 1024 * 1024;
const CIT_WARN_BUF_BYTES: usize = 256;
const CIT_PROBE_HIGH_BASE: u64 = 0x0000_0080_0000_0000;
const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

const CIT_SELFTEST_EXPECTED: i64 = 42;
const CIT_ERR_INVALID_ARG: i64 = -1;
const CIT_ERR_ALLOC: i64 = -2;
const CIT_ERR_CFI: i64 = -3;
const CIT_ERR_RESULT_MISMATCH: i64 = -4;
const CIT_ERR_COMPILE: i64 = -5;
const CIT_ERR_UTF8: i64 = -6;

#[cfg(target_arch = "x86_64")]
const SELFTEST_RET_42: &[u8] = &[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];
#[cfg(target_arch = "aarch64")]
const SELFTEST_RET_42: &[u8] = &[0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];

extern "C" {
    fn mmap(addr: *mut u8, length: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn madvise(addr: *mut u8, length: usize, advice: i32) -> i32;
}

static LAST_MONOTONIC_NS: AtomicU64 = AtomicU64::new(0);

fn hros_page_size() -> usize {
    HROS_PAGE_SIZE
}

unsafe fn hros_alloc_pages(len: usize, prot: PageProt) -> *mut c_void {
    let ptr = mmap(
        core::ptr::null_mut(),
        len,
        prot.to_posix_bits(),
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
        -1,
        0,
    );
    if ptr == MAP_FAILED {
        core::ptr::null_mut()
    } else {
        ptr.cast::<c_void>()
    }
}

unsafe fn hros_protect_pages(ptr: *mut c_void, len: usize, prot: PageProt) -> i32 {
    mprotect(ptr.cast::<u8>(), len, prot.to_posix_bits())
}

unsafe fn hros_free_pages(ptr: *mut c_void, len: usize) -> i32 {
    munmap(ptr.cast::<u8>(), len)
}

unsafe fn hros_decommit_pages(ptr: *mut c_void, len: usize) -> i32 {
    madvise(ptr.cast::<u8>(), len, MADV_DONTNEED)
}

unsafe fn hros_flush_icache(rw_ptr: *const u8, rx_ptr: *const u8, len: usize) {
    fence(Ordering::SeqCst);
    crate::cpu_local::hr_hw_fence();
    #[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
    {
        if !core::ptr::eq(rw_ptr, rx_ptr) && !rw_ptr.is_null() {
            crate::paging::sync_aarch64_icache_range(rw_ptr as u64, len);
        }
        crate::paging::sync_aarch64_icache_range(rx_ptr as u64, len);
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64", not(test))))]
    {
        cit::default_arch_flush_icache(rw_ptr, rx_ptr, len);
    }
}

fn hros_sync_core() -> bool {
    // SAFETY: Reads the kernel's online-CPU count and broadcasts SMP TLB shootdown if >1 CPU.
    unsafe {
        if crate::paging::count_online_cpus() <= 1 {
            return false;
        }
        crate::paging::hr_broadcast_tlb_flush();
    }
    true
}

fn hros_monotonic_nanos() -> u64 {
    #[cfg(target_arch = "x86_64")]
    let ticks = unsafe { crate::interrupts::hr_get_ticks() };
    #[cfg(target_arch = "aarch64")]
    let ticks = unsafe { crate::hw_io::hr_get_ticks() };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let ticks: i64 = 0;

    let base_ns = ticks.max(0).unsigned_abs().saturating_mul(NS_PER_PIT_TICK);
    let mut prev = LAST_MONOTONIC_NS.load(Ordering::Relaxed);
    loop {
        let next = base_ns.max(prev.saturating_add(1));
        match LAST_MONOTONIC_NS.compare_exchange_weak(
            prev,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return next,
            Err(observed) => prev = observed,
        }
    }
}

fn hros_yield_now() {
    core::hint::spin_loop();
}

fn hros_current_thread_tag() -> u64 {
    let pid = crate::cpu_local::hr_get_current_pid().max(0) as u64;
    let cpu_id = crate::cpu_local::current_cpu_id() as u64;
    (pid << 16) | ((cpu_id & 0xFFFF) + 1)
}

fn hros_is_single_threaded() -> bool {
    // SAFETY: Queries the read-only online-CPU count maintained by HR-OS SMP bringup.
    unsafe { crate::paging::count_online_cpus() <= 1 }
}

struct StackLogBuf {
    buf: [u8; CIT_WARN_BUF_BYTES],
    len: usize,
}

impl StackLogBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; CIT_WARN_BUF_BYTES],
            len: 0,
        }
    }

    fn push_bytes(&mut self, src: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let take = src.len().min(avail);
        if take > 0 {
            self.buf[self.len..self.len + take].copy_from_slice(&src[..take]);
            self.len += take;
        }
    }

    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(test)
    ))]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for StackLogBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

#[cfg(all(target_os = "none", not(test)))]
fn emit_serial_bytes(bytes: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `bytes` is a valid slice printed synchronously to COM1.
    unsafe {
        crate::interrupts::serial_print_str(bytes);
    }
    #[cfg(target_arch = "aarch64")]
    for &b in bytes {
        crate::hw_io::serial_putchar(b);
    }
}

fn hros_log_warn(args: fmt::Arguments<'_>) {
    let mut msg = StackLogBuf::new();
    match msg.write_fmt(args) {
        Ok(()) => {
            msg.push_bytes(b"\r\n");
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                target_os = "none",
                not(test)
            ))]
            emit_serial_bytes(msg.as_bytes());
        }
        Err(_fmt_err) => {
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                target_os = "none",
                not(test)
            ))]
            emit_serial_bytes(b"cit: diagnostic format error\r\n");
        }
    }
}

static HROS_CIT_OPS: BareMetalExecOps = BareMetalExecOps::minimal(
    hros_page_size,
    hros_alloc_pages,
    hros_protect_pages,
    hros_free_pages,
)
.with_decommit_pages(hros_decommit_pages)
.with_flush_icache(hros_flush_icache)
.with_smp_hooks(
    hros_sync_core,
    hros_current_thread_tag,
    hros_is_single_threaded,
)
.with_timing(hros_monotonic_nanos, hros_yield_now)
.with_log_warn(hros_log_warn);

/// Idempotently registers HR-OS's hardware W^X [`BareMetalExecOps`] table with `cit`.
pub fn ensure_cit_platform_registered() {
    if cit::bare_metal_exec_ops().is_none() {
        // SAFETY: `HROS_CIT_OPS` delegates to HR-OS's page-aligned W^X VMA allocator, SMP TLB
        // shootdown, hardware cache maintenance, and monotonic clock hooks.
        match unsafe { register_bare_metal_exec_ops(&HROS_CIT_OPS) } {
            Ok(()) => {}
            Err(already) => {
                debug_assert!(
                    cit::bare_metal_exec_ops().is_some(),
                    "cit platform registration failed without active backend: {already}"
                );
            }
        }
    }
}

struct KernelCitRuntime {
    arena: JitPageArena,
    cache: CompileCache<String, ExecutableSlabSlot, CIT_CACHE_SHARDS>,
}

static KERNEL_CIT_RUNTIME: Mutex<Option<Arc<KernelCitRuntime>>> = Mutex::new(None);

fn kernel_cit_runtime() -> Arc<KernelCitRuntime> {
    ensure_cit_platform_registered();
    let mut guard = KERNEL_CIT_RUNTIME.lock();
    if let Some(rt) = guard.as_ref() {
        return Arc::clone(rt);
    }
    let rt = Arc::new(KernelCitRuntime {
        arena: JitPageArena::with_max_bytes(CIT_ARENA_MAX_BYTES),
        cache: CompileCache::with_byte_budget(
            CIT_CACHE_ENTRIES_PER_SHARD,
            CIT_CACHE_BYTES_PER_SHARD,
        ),
    });
    *guard = Some(Arc::clone(&rt));
    rt
}

#[inline]
fn hash_source_bytes(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn compile_into_cit_slot(arena: &JitPageArena, source: &str) -> Result<ExecutableSlabSlot, i64> {
    let probe = match hr_codegen_cl::compile_jit_for_host_at(source, CIT_PROBE_HIGH_BASE) {
        Ok(bytes) => bytes,
        Err(errors) => {
            hros_log_warn(format_args!(
                "cit: compile probe failed ({} errors)",
                errors.len()
            ));
            return Err(CIT_ERR_COMPILE);
        }
    };
    if probe.is_empty() {
        return Err(CIT_ERR_COMPILE);
    }
    let reserve_len = probe.len();
    match arena.try_alloc_exec_with(reserve_len, FunctionKind::JitEntry, |dst, rx_ptr| {
        let emitted = match hr_codegen_cl::compile_jit_for_host_at(source, rx_ptr.addr() as u64) {
            Ok(bytes) => bytes,
            Err(errors) => {
                hros_log_warn(format_args!(
                    "cit: compile emit failed ({} errors)",
                    errors.len()
                ));
                return Err(CIT_ERR_COMPILE);
            }
        };
        if emitted.len() > dst.len() {
            return Err(CIT_ERR_ALLOC);
        }
        dst[..emitted.len()].copy_from_slice(&emitted);
        if emitted.len() < dst.len() {
            #[cfg(target_arch = "x86_64")]
            dst[emitted.len()..].fill(0xCC);
            #[cfg(not(target_arch = "x86_64"))]
            dst[emitted.len()..].fill(0x00);
        }
        Ok(())
    }) {
        Ok(slot) => Ok(slot),
        Err(InitError::Alloc(err)) => {
            hros_log_warn(format_args!("cit: slab alloc failed: {err}"));
            Err(CIT_ERR_ALLOC)
        }
        Err(InitError::Init(code)) => Err(code),
    }
}

/// Runs a complete bare-metal `cit` W^X self-test:
/// 1. Registers [`HROS_CIT_OPS`] on HR-OS's hardware W^X VMA page tables.
/// 2. Reserves a contiguous guarded `VaWindow` + `HostPcMap`, publishes native machine code into
///    an [`ExecutableSlabSlot`], verifies forward-edge CFI (`CodePointerHandle`), executes it,
///    and asserts return value `42`.
/// 3. Verifies `CompileCache` caching and clean slab reclamation (0 leaked slabs).
///
/// Returns `42` on success or a negative `CIT_ERR_*` status code on failure.
#[no_mangle]
pub extern "C" fn hr_cit_selftest() -> i64 {
    ensure_cit_platform_registered();
    let Ok(arena) = JitPageArena::with_va_window(CIT_SELFTEST_WINDOW_BYTES) else {
        return CIT_ERR_ALLOC;
    };
    let Some(Ok(pc_map)) = arena.create_pc_map() else {
        return CIT_ERR_ALLOC;
    };
    let Ok(slot) = arena.alloc_exec(SELFTEST_RET_42) else {
        return CIT_ERR_ALLOC;
    };
    if slot.kind() != FunctionKind::JitEntry || slot.as_bytes() != SELFTEST_RET_42 {
        return CIT_ERR_CFI;
    }
    let Some(verified) = slot.resolve_verified() else {
        return CIT_ERR_CFI;
    };
    if verified != slot.as_ptr()
        || slot
            .resolve_verified_typed(FunctionKind::IcHandler)
            .is_some()
    {
        return CIT_ERR_CFI;
    }
    if let Err(err) = pc_map.insert_slot(
        slot.as_ptr().addr(),
        slot.len(),
        vec![TrapSiteRecord {
            native_end_off: slot.len() as u32,
            guest_pc: 0x4200,
            pcode_sub_idx: 0,
            insns_retired_in_passage: 1,
            live_reg_flush_id: 0,
        }],
    ) {
        hros_log_warn(format_args!("cit: selftest pc_map insert failed: {err}"));
        return CIT_ERR_ALLOC;
    }
    if pc_map
        .lookup(slot.as_ptr().addr())
        .is_none_or(|rec| rec.guest_pc != 0x4200)
    {
        return CIT_ERR_CFI;
    }

    // SAFETY: `verified` points to W^X-sealed, I-cache-flushed `SELFTEST_RET_42` machine code.
    let func: extern "C" fn() -> i64 = unsafe { core::mem::transmute(verified) };
    let value = func();
    if value != CIT_SELFTEST_EXPECTED {
        return CIT_ERR_RESULT_MISMATCH;
    }

    let cache: CompileCache<u64, i64, CIT_CACHE_SHARDS> = CompileCache::new(4);
    let cached = match cache.get_or_try_compile::<i64, _>(1, 1, || Ok(value)) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if cached != CIT_SELFTEST_EXPECTED || cache.stats().entries != 1 {
        return CIT_ERR_RESULT_MISMATCH;
    }

    drop(slot);
    arena.release_unused_slabs();
    if arena.stats().live_slabs != 0 {
        return CIT_ERR_ALLOC;
    }

    // Verify post-decommit (`madvise(..., MADV_DONTNEED)`) slab re-commit and execution on the
    // same `VaWindow` so bare-metal page-table reclamation + re-protection are exercised live.
    let Ok(reused_slot) = arena.alloc_exec(SELFTEST_RET_42) else {
        return CIT_ERR_ALLOC;
    };
    let Some(reused_verified) = reused_slot.resolve_verified() else {
        return CIT_ERR_CFI;
    };
    // SAFETY: `reused_verified` points to freshly re-committed, W^X-sealed `SELFTEST_RET_42` code.
    let reused_func: extern "C" fn() -> i64 = unsafe { core::mem::transmute(reused_verified) };
    if reused_func() != CIT_SELFTEST_EXPECTED {
        return CIT_ERR_RESULT_MISMATCH;
    }
    drop(reused_slot);
    arena.release_unused_slabs();
    if arena.stats().live_slabs != 0 {
        return CIT_ERR_ALLOC;
    }
    value
}

/// Compiles HR-Lang source `[src_ptr, src_ptr + src_len)` via `hr-codegen-cl`, publishes and
/// caches the native code in HR-OS's bounded W^X [`cit::JitPageArena`] + [`cit::CompileCache`],
/// verifies its forward-edge CFI handle, executes it, and returns its `i64` result.
///
/// # Safety
/// `src_ptr` must reference a readable UTF-8 buffer of `src_len` bytes in kernel address space.
#[no_mangle]
pub unsafe extern "C" fn hr_cit_compile_and_run(src_ptr: i64, src_len: i64) -> i64 {
    if src_ptr <= 0 || src_len <= 0 {
        return CIT_ERR_INVALID_ARG;
    }
    let len = src_len as usize;
    if len > CIT_MAX_SRC_BYTES {
        return CIT_ERR_INVALID_ARG;
    }
    let translated = crate::hw_io::translate_addr(src_ptr);
    if translated < HROS_PAGE_SIZE || translated.checked_add(len).is_none() {
        return CIT_ERR_INVALID_ARG;
    }
    // SAFETY: Caller guarantees `[translated, translated + len)` is readable kernel memory.
    let raw = core::slice::from_raw_parts(translated as *const u8, len);
    let Ok(source) = core::str::from_utf8(raw) else {
        return CIT_ERR_UTF8;
    };

    let rt = kernel_cit_runtime();
    let hash = hash_source_bytes(raw);
    let slot = match rt.cache.get_or_try_compile_weighted_by(
        hash,
        |existing| existing.as_str() == source,
        || String::from(source),
        |compiled: &ExecutableSlabSlot| compiled.footprint_bytes(),
        || compile_into_cit_slot(&rt.arena, source),
    ) {
        Ok(slot) => slot,
        Err(code) => return code,
    };

    let Some(verified) = slot.resolve_verified() else {
        return CIT_ERR_CFI;
    };
    // SAFETY: `verified` is a CFI-checked, W^X-sealed `fn() -> i64` entry compiled by `hr-codegen-cl`.
    let entry: extern "C" fn() -> i64 = core::mem::transmute(verified);
    entry()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_metal_cit_selftest_and_hr_lang_compile_cache_roundtrip() {
        assert_eq!(hr_cit_selftest(), CIT_SELFTEST_EXPECTED);

        let src = "cook main || ~> d-_-b {uwu} cooked 6 *_* 7 >_< {owo}";
        let res1 = unsafe { hr_cit_compile_and_run(src.as_ptr() as i64, src.len() as i64) };
        assert_eq!(res1, 42);

        let rt = kernel_cit_runtime();
        let hits_before = rt.cache.stats().hits;
        let res2 = unsafe { hr_cit_compile_and_run(src.as_ptr() as i64, src.len() as i64) };
        assert_eq!(res2, 42);
        assert!(
            rt.cache.stats().hits > hits_before,
            "second hr_cit_compile_and_run must hit cit::CompileCache"
        );
    }

    #[test]
    fn monotonic_nanos_never_regresses_across_512_subtick_calls() {
        let mut prev = hros_monotonic_nanos();
        for step in 0..512 {
            let cur = hros_monotonic_nanos();
            assert!(
                cur > prev,
                "hros_monotonic_nanos regressed at step {step}: {cur} <= {prev}"
            );
            prev = cur;
        }
        assert!(hros_current_thread_tag() >= 1);
        assert!(HROS_CIT_OPS.decommit_pages.is_some());
    }
}
