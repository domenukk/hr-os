//! Bare-metal POSIX threading (`pthread`) and cooperative scheduler.
//!
//! Provides a 48-slot (`MAX_THREADS = 48`) cooperative scheduler with 4 KiB-aligned
//! 4 MiB worker stacks (`ThreadStack`), Variant-II `%fs` ELF TLS blocks plus
//! per-thread `pthread_key_t` slots, and blocking mutex, rwlock, condvar, and
//! futex synchronization primitives (`pthread_create` returns `EAGAIN` only when
//! all 48 slots are occupied).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::errno_impl::EAGAIN;

pub(crate) const THREAD_STATE_EMPTY: u32 = 0;
pub(crate) const THREAD_STATE_READY: u32 = 1;
pub(crate) const THREAD_STATE_RUNNING: u32 = 2;
pub(crate) const THREAD_STATE_FINISHED: u32 = 3;
pub(crate) const THREAD_STATE_BLOCKED: u32 = 4;
pub(crate) const THREAD_STATE_CLAIMED: u32 = 5;
pub(crate) const THREAD_STATE_DETACHED_EXIT: u32 = 6;

const PTHREAD_CREATE_DETACHED: i32 = 1;

/// 64-bit bitmask of runnable worker/main slots (`state == THREAD_STATE_READY`).
pub(crate) static READY_MASK: AtomicU64 = AtomicU64::new(0);
/// 64-bit bitmask of blocked slots (`state == THREAD_STATE_BLOCKED`).
pub(crate) static BLOCKED_MASK: AtomicU64 = AtomicU64::new(0);
/// 64-bit bitmask of slots currently yielding inside a timed sleep or idle I/O poll
/// (`clock_nanosleep` / `nanosleep` / `usleep` / `poll` / `epoll_wait`).
pub(crate) static SLEEPING_MASK: AtomicU64 = AtomicU64::new(0);
/// Lock-contention direct hand-off hint set by `wake_channel_one` so the next
/// `schedule()` immediately dispatches the woken waiter in O(1).
pub(crate) static NEXT_WAKE_HINT: AtomicU32 = AtomicU32::new(u32::MAX);

#[repr(align(64))]
pub(crate) struct AlignedWaitChannels([AtomicU64; MAX_THREADS]);
pub(crate) static WCHAN_TABLE: AlignedWaitChannels =
    AlignedWaitChannels([const { AtomicU64::new(0) }; MAX_THREADS]);

#[inline]
pub(crate) unsafe fn set_slot_state(slot: usize, state: u32) {
    if slot >= MAX_THREADS {
        return;
    }
    let bit = 1u64 << slot;
    if state == THREAD_STATE_READY {
        BLOCKED_MASK.fetch_and(!bit, Ordering::Release);
        TCB[slot].state.store(THREAD_STATE_READY, Ordering::Release);
        READY_MASK.fetch_or(bit, Ordering::Release);
    } else if state == THREAD_STATE_BLOCKED {
        READY_MASK.fetch_and(!bit, Ordering::Release);
        SLEEPING_MASK.fetch_and(!bit, Ordering::Release);
        TCB[slot]
            .state
            .store(THREAD_STATE_BLOCKED, Ordering::Release);
        BLOCKED_MASK.fetch_or(bit, Ordering::Release);
    } else {
        READY_MASK.fetch_and(!bit, Ordering::Release);
        BLOCKED_MASK.fetch_and(!bit, Ordering::Release);
        if matches!(
            state,
            THREAD_STATE_EMPTY | THREAD_STATE_FINISHED | THREAD_STATE_DETACHED_EXIT
        ) {
            SLEEPING_MASK.fetch_and(!bit, Ordering::Release);
        }
        TCB[slot].state.store(state, Ordering::Release);
    }
}

#[inline]
pub(crate) unsafe fn prepare_slot_wait(slot: usize, wchan: u64) {
    if slot < MAX_THREADS {
        WCHAN_TABLE.0[slot].store(wchan, Ordering::SeqCst);
        set_slot_state(slot, THREAD_STATE_BLOCKED);
        core::sync::atomic::fence(Ordering::SeqCst);
    }
}

#[inline]
pub(crate) unsafe fn clear_slot_wait(slot: usize) {
    if slot < MAX_THREADS {
        WCHAN_TABLE.0[slot].store(0, Ordering::Release);
        if TCB[slot].state.load(Ordering::Acquire) == THREAD_STATE_BLOCKED {
            set_slot_state(slot, THREAD_STATE_RUNNING);
        }
    }
}

/// Yields CPU while waiting inside a timed sleep or idle I/O poll without marking the
/// slot as CPU-bound, clearing `SLEEPING_MASK` immediately upon resume.
///
/// # Safety
/// Must be called from a valid bare-metal or host-test pthread context.
#[inline]
pub unsafe fn sleep_yield() {
    let slot = CURRENT_SLOT;
    let bit = if slot < MAX_THREADS { 1u64 << slot } else { 0 };
    if bit != 0 {
        SLEEPING_MASK.fetch_or(bit, Ordering::Release);
    }
    schedule();
    if bit != 0 {
        SLEEPING_MASK.fetch_and(!bit, Ordering::Release);
    }
}

/// Returns non-zero if any secondary worker pthread (`slot >= 1`) has active CPU work
/// (`READY` and not merely yielding inside `nanosleep`/`usleep`/`poll`/`epoll_wait`).
///
/// # Safety
/// Safe atomic bitmask query across `READY_MASK` and `SLEEPING_MASK`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_has_runnable_threads() -> i32 {
    let active_workers =
        READY_MASK.load(Ordering::Acquire) & !SLEEPING_MASK.load(Ordering::Acquire) & !1u64;
    (active_workers != 0) as i32
}

// ==========================================================================
// Types
// ==========================================================================

/// Opaque pthread_t — just a usize handle.
pub(crate) type PthreadT = usize;

// ==========================================================================
// Thread creation / management
// ==========================================================================

mod pthread_tls;

#[cfg(all(not(test), target_arch = "x86_64"))]
use pthread_tls::arm_stack_guard_page;
use pthread_tls::init_slot_tls_block;
pub use pthread_tls::save_pristine_tdata;
#[cfg(test)]
pub(crate) use pthread_tls::{compute_aarch64_tls_offset, layout_aarch64_variant1_tls};
pub(crate) use pthread_tls::{get_fs_base, set_fs_base};

pub(crate) unsafe fn get_fs_base_pub() -> u64 {
    get_fs_base()
}

pub(crate) unsafe fn set_fs_base_pub(val: u64) {
    set_fs_base(val);
}

pub const MAX_THREADS: usize = 48;
pub const MAX_SMP_CPUS: usize = 16;
pub const STACK_GUARD_SIZE: usize = 4096;

/// Per-CPU active pthread slot table (SMP-ready companion to BSP `CURRENT_SLOT`).
pub static CPU_CURRENT_SLOT: [core::sync::atomic::AtomicUsize; MAX_SMP_CPUS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; MAX_SMP_CPUS];

static NEXT_THREAD_ID: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(2);
static mut THREAD_RESULTS: [*mut u8; MAX_THREADS] = [core::ptr::null_mut(); MAX_THREADS];

// 384 KiB per thread on `servo_user` (18 MiB total so `.bss` ends well below `0x6E00_0000`);
// 64 KiB on `slim_arena` standalone microkernels; 4 MiB on full `kernel32.elf`.
#[cfg(feature = "slim_arena")]
pub(crate) const THREAD_STACK_SIZE: usize = 64 * 1024;
#[cfg(all(
    not(feature = "slim_arena"),
    feature = "servo_user",
    not(target_arch = "aarch64")
))]
pub(crate) const THREAD_STACK_SIZE: usize = 384 * 1024;
#[cfg(all(
    not(feature = "slim_arena"),
    feature = "servo_user",
    target_arch = "aarch64"
))]
pub(crate) const THREAD_STACK_SIZE: usize = 512 * 1024;
#[cfg(all(not(feature = "slim_arena"), not(feature = "servo_user")))]
pub(crate) const THREAD_STACK_SIZE: usize = 4 * 1024 * 1024;
pub const PTHREAD_ATTR_SIZE: usize = 56;
#[cfg(not(feature = "servo_user"))]
pub const MAIN_STACK_BASE: usize = 0xBE00_0000;
#[cfg(not(feature = "servo_user"))]
pub const MAIN_STACK_SIZE: usize = 0x0100_0000;
#[cfg(not(feature = "servo_user"))]
pub const MAIN_STACK_TOP: usize = MAIN_STACK_BASE + MAIN_STACK_SIZE;
#[cfg(all(feature = "servo_user", not(target_arch = "aarch64")))]
pub const MAIN_STACK_TOP: usize = 0x0000_007F_FF00_0000;
#[cfg(all(feature = "servo_user", target_arch = "aarch64"))]
pub const MAIN_STACK_TOP: usize = 0x0000_007F_BF00_0000;
#[cfg(feature = "servo_user")]
pub const MAIN_STACK_SIZE: usize = 0x0080_1000;
#[cfg(feature = "servo_user")]
pub const MAIN_STACK_BASE: usize = MAIN_STACK_TOP - MAIN_STACK_SIZE;
pub(super) const ATTR_HAS_TARGET_MAGIC: u64 = 0x4852_5448_4154_5452;

#[repr(align(4096))]
#[derive(Copy, Clone)]
pub(super) struct ThreadStack(pub(super) [u8; THREAD_STACK_SIZE]);
static EMPTY_STACK: ThreadStack = ThreadStack([0; THREAD_STACK_SIZE]);
pub(super) static mut THREAD_STACKS: [ThreadStack; MAX_THREADS] = [EMPTY_STACK; MAX_THREADS];

const _: () = {
    assert!(core::mem::align_of::<ThreadStack>() == 4096);
};

pub struct Tcb {
    sp: u64,
    pub(crate) fs_base: u64,
    pub(crate) tid: usize,
    pub(crate) state: AtomicU32,
    pub(crate) detached: core::sync::atomic::AtomicBool,
    routine: Option<extern "C" fn(*mut u8) -> *mut u8>,
    arg: *mut u8,
    tls_values: [*mut u8; 256],
}
pub static mut TCB: [Tcb; MAX_THREADS] = [const {
    Tcb {
        sp: 0,
        fs_base: 0,
        tid: 0,
        state: AtomicU32::new(THREAD_STATE_EMPTY),
        detached: core::sync::atomic::AtomicBool::new(false),
        routine: None,
        arg: core::ptr::null_mut(),
        tls_values: [core::ptr::null_mut(); 256],
    }
}; MAX_THREADS];
pub static mut CURRENT_SLOT: usize = 0;
pub static mut CURRENT_TID: usize = 1;

#[inline]
pub(crate) unsafe fn slot_linux_tid(slot: usize) -> usize {
    if slot == 0 || slot >= MAX_THREADS {
        1
    } else if TCB[slot].tid != 0 {
        TCB[slot].tid
    } else {
        MAX_THREADS + slot
    }
}

#[inline]
pub(crate) unsafe fn current_linux_tid() -> i64 {
    slot_linux_tid(CURRENT_SLOT) as i64
}

/// Saves callee-saved registers (including AAPCS64 `d8..d15` on `aarch64`) and `sp` into `_buf`.
///
/// # Safety
/// `_buf` must point to a writable jump buffer (`>= 64` bytes on `x86_64`, `>= 168` bytes on `aarch64`).
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn thread_setjmp(_buf: *mut u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "mov [rdi], rbx",
        "mov [rdi + 8], rsp",
        "mov [rdi + 16], rbp",
        "mov [rdi + 24], r12",
        "mov [rdi + 32], r13",
        "mov [rdi + 40], r14",
        "mov [rdi + 48], r15",
        "mov rax, [rsp]",
        "mov [rdi + 56], rax",
        "xor rax, rax",
        "ret",
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x1, sp",
        "str x1, [x0, #96]",
        "stp d8,  d9,  [x0, #104]",
        "stp d10, d11, [x0, #120]",
        "stp d12, d13, [x0, #136]",
        "stp d14, d15, [x0, #152]",
        "mov x0, #0",
        "ret",
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

/// Restores callee-saved registers (including AAPCS64 `d8..d15`) and `sp` from `thread_setjmp`.
///
/// # Safety
/// `_buf` must hold a live frame captured by `thread_setjmp` whose stack frame has not exited.
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn thread_longjmp(_buf: *const u64, _val: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "mov rbx, [rdi]",
        "mov rsp, [rdi + 8]",
        "mov rbp, [rdi + 16]",
        "mov r12, [rdi + 24]",
        "mov r13, [rdi + 32]",
        "mov r14, [rdi + 40]",
        "mov r15, [rdi + 48]",
        "mov rdx, [rdi + 56]",
        "mov [rsp], rdx",
        "mov rax, rsi",
        "ret",
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldr x2, [x0, #96]",
        "ldp d8,  d9,  [x0, #104]",
        "ldp d10, d11, [x0, #120]",
        "ldp d12, d13, [x0, #136]",
        "ldp d14, d15, [x0, #152]",
        "mov sp, x2",
        "mov x0, x1",
        "ret",
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ud2");
}

/// Switches cooperative thread stacks from `*_prev_sp` to `*_next_sp`.
///
/// # Safety
/// `_prev_sp` and `_next_sp` must point to valid TCB `sp` slots with initialized context frames.
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn context_switch(_prev_sp: *mut u64, _next_sp: *const u64) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, [rsi]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        // 160-byte (10 * 16, 16B-aligned) AAPCS64 frame: x19..x30 [0..96) + d8..d15 [96..160).
        "sub sp, sp, #160",
        "stp x19, x20, [sp, #0]",
        "stp x21, x22, [sp, #16]",
        "stp x23, x24, [sp, #32]",
        "stp x25, x26, [sp, #48]",
        "stp x27, x28, [sp, #64]",
        "stp x29, x30, [sp, #80]",
        "stp d8,  d9,  [sp, #96]",
        "stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]",
        "stp d14, d15, [sp, #144]",
        "mov x2, sp",
        "str x2, [x0]",
        "ldr x2, [x1]",
        "mov sp, x2",
        "ldp d14, d15, [sp, #144]",
        "ldp d12, d13, [sp, #128]",
        "ldp d10, d11, [sp, #112]",
        "ldp d8,  d9,  [sp, #96]",
        "ldp x29, x30, [sp, #80]",
        "ldp x27, x28, [sp, #64]",
        "ldp x25, x26, [sp, #48]",
        "ldp x23, x24, [sp, #32]",
        "ldp x21, x22, [sp, #16]",
        "ldp x19, x20, [sp, #0]",
        "add sp, sp, #160",
        "ret",
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

static mut SCHED_COUNT: u32 = 0;

/// Executes a 3-argument internal `futex` operation on `uaddr` (delegates to `futex_syscall`).
///
/// # Safety
/// `uaddr` must be 4-byte-aligned and point to a readable `AtomicU32` when non-null.
pub unsafe fn futex_op(uaddr: u64, op: u32, val: u32) {
    if uaddr == 0 {
        return;
    }
    let mask = if (op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)) == FUTEX_WAKE_BITSET
        || (op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)) == FUTEX_WAIT_BITSET
    {
        FUTEX_BITSET_MATCH_ANY
    } else {
        0
    };
    if futex_syscall(uaddr, op, val, 0, 0, mask) < 0 && crate::is_serial_verbose() {
        crate::serial_log(b"[pthread] futex_op returned error");
    }
}

/// Wakes all threads blocked on wait channel `wchan`.
///
/// # Safety
/// Safe atomic wait-channel broadcast.
pub unsafe fn wake_channel(wchan: u64) {
    wake_channel_all(wchan);
}

/// Wakes a single thread blocked on wait channel `wchan` and records `NEXT_WAKE_HINT`.
///
/// # Safety
/// Safe atomic wait-channel wakeup.
#[inline]
pub unsafe fn wake_channel_one(wchan: u64) {
    if wchan == 0 {
        return;
    }
    let mut mask = BLOCKED_MASK.load(Ordering::SeqCst);
    while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if i < MAX_THREADS
            && TCB[i].state.load(Ordering::Acquire) == THREAD_STATE_BLOCKED
            && WCHAN_TABLE.0[i].load(Ordering::Acquire) == wchan
        {
            WCHAN_TABLE.0[i].store(0, Ordering::Release);
            set_slot_state(i, THREAD_STATE_READY);
            NEXT_WAKE_HINT.store(i as u32, Ordering::Release);
            break;
        }
    }
}

/// Wakes all threads blocked on wait channel `wchan`.
///
/// # Safety
/// Safe atomic wait-channel broadcast.
#[inline]
pub unsafe fn wake_channel_all(wchan: u64) {
    if wchan == 0 {
        return;
    }
    let mut mask = BLOCKED_MASK.load(Ordering::SeqCst);
    while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if i < MAX_THREADS
            && TCB[i].state.load(Ordering::Acquire) == THREAD_STATE_BLOCKED
            && WCHAN_TABLE.0[i].load(Ordering::Acquire) == wchan
        {
            WCHAN_TABLE.0[i].store(0, Ordering::Release);
            set_slot_state(i, THREAD_STATE_READY);
        }
    }
}

/// Marks the current slot blocked on `wchan` and yields to the scheduler.
///
/// # Safety
/// Must be called from an active pthread context.
pub unsafe fn block_channel(wchan: u64) {
    let slot = CURRENT_SLOT;
    prepare_slot_wait(slot, wchan);
    schedule();
    clear_slot_wait(slot);
}

#[inline(never)]
pub(crate) unsafe fn select_next_ready_slot(prev: usize) -> usize {
    let hint = NEXT_WAKE_HINT.swap(u32::MAX, Ordering::AcqRel) as usize;
    if hint < MAX_THREADS
        && hint != prev
        && (READY_MASK.load(Ordering::Acquire) & (1u64 << hint)) != 0
        && TCB[hint].state.load(Ordering::Acquire) == THREAD_STATE_READY
    {
        return hint;
    }

    let ready = READY_MASK.load(Ordering::Acquire) & !(1u64 << prev);
    let active_ready = ready & !SLEEPING_MASK.load(Ordering::Acquire);
    let pool = if active_ready != 0 {
        active_ready
    } else {
        ready
    };
    if pool != 0 {
        let shift = (prev + 1) & 63;
        let upper = if shift < 64 {
            pool & (!0u64 << shift)
        } else {
            0
        };
        let cand = if upper != 0 {
            upper.trailing_zeros() as usize
        } else {
            pool.trailing_zeros() as usize
        };
        if cand < MAX_THREADS && TCB[cand].state.load(Ordering::Acquire) == THREAD_STATE_READY {
            cand
        } else {
            prev
        }
    } else {
        prev
    }
}

/// Lock-free SMP worker claim: atomically transitions one `THREAD_STATE_READY` worker slot
/// (`1..MAX_THREADS`) to `THREAD_STATE_RUNNING`, clears its `READY_MASK` bit, and records it
/// in `CPU_CURRENT_SLOT[cpu_id]`. Returns the claimed slot index or `-1` if no worker is ready.
///
/// # Safety
/// Must be called from a valid supervisor/pthread scheduler context with `cpu_id < MAX_SMP_CPUS`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_pthread_try_claim_worker(cpu_id: usize) -> i32 {
    if cpu_id >= MAX_SMP_CPUS {
        return -1;
    }
    let ready = READY_MASK.load(Ordering::Acquire) & !1u64;
    let active = ready & !SLEEPING_MASK.load(Ordering::Acquire);
    let mut scan = if active != 0 { active } else { ready };
    while scan != 0 {
        let cand = scan.trailing_zeros() as usize;
        scan &= scan - 1;
        if cand == 0 || cand >= MAX_THREADS {
            continue;
        }
        match TCB[cand].state.compare_exchange(
            THREAD_STATE_READY,
            THREAD_STATE_RUNNING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_prev) => {
                READY_MASK.fetch_and(!(1u64 << cand), Ordering::AcqRel);
                CPU_CURRENT_SLOT[cpu_id].store(cand, Ordering::Release);
                return cand as i32;
            }
            Err(_raced) => continue,
        }
    }
    -1
}

/// Cooperative scheduler entry point in host test mode (`yield_now`).
///
/// # Safety
/// Safe in host test threads.
#[cfg(test)]
pub unsafe fn schedule() {
    SCHED_COUNT = SCHED_COUNT.wrapping_add(1);
    std::thread::yield_now();
}

/// Cooperative bare-metal pthread context switcher.
///
/// # Safety
/// Must be called with valid TCB stack frames and initialized TLS blocks.
#[cfg(not(test))]
pub unsafe fn schedule() {
    if TCB[0].state.load(Ordering::Acquire) == THREAD_STATE_EMPTY {
        set_slot_state(0, THREAD_STATE_RUNNING);
    }

    SCHED_COUNT = SCHED_COUNT.wrapping_add(1);

    let prev = CURRENT_SLOT;
    let mut next = select_next_ready_slot(prev);

    // If the current thread is blocked or finished and no other thread is Ready,
    // fallback to Thread 0 (main thread / event loop) if runnable.
    let prev_state = TCB[prev].state.load(Ordering::Acquire);
    let prev_inactive = matches!(
        prev_state,
        THREAD_STATE_BLOCKED | THREAD_STATE_FINISHED | THREAD_STATE_DETACHED_EXIT
    );
    if prev_inactive && next == prev {
        let t0_state = TCB[0].state.load(Ordering::Acquire);
        if t0_state == THREAD_STATE_READY || t0_state == THREAD_STATE_RUNNING {
            next = 0;
        }
    }

    if next == prev && !prev_inactive {
        return;
    }

    if prev_state == THREAD_STATE_RUNNING {
        set_slot_state(prev, THREAD_STATE_READY);
    }

    if TCB[prev].fs_base == 0 {
        TCB[prev].fs_base = get_fs_base();
    }

    CURRENT_SLOT = next;
    CURRENT_TID = slot_linux_tid(next);
    set_slot_state(next, THREAD_STATE_RUNNING);

    if TCB[next].fs_base != TCB[prev].fs_base {
        set_fs_base(TCB[next].fs_base);
    }

    context_switch(
        core::ptr::addr_of_mut!(TCB[prev].sp),
        core::ptr::addr_of!(TCB[next].sp),
    );
}

pub(crate) unsafe fn print_hex(val: u64) {
    crate::serial_write(b"0x");
    if val == 0 {
        crate::serial_putchar(b'0');
        return;
    }
    let mut started = false;
    for shift in (0..16).rev() {
        let digit = ((val >> (shift * 4)) & 0xf) as u8;
        if digit != 0 || started || shift == 0 {
            started = true;
            let ch = if digit < 10 {
                b'0' + digit
            } else {
                b'a' + digit - 10
            };
            crate::serial_putchar(ch);
        }
    }
}

/// Naked entry stub that guarantees a 16-byte-aligned stack before handing
/// control to the Rust trampoline. New threads are entered via `thread_longjmp`
/// (which transfers control with `ret`), so the incoming RSP alignment does not
/// necessarily satisfy the x86-64 SysV ABI (at a `call` target RSP must be
/// congruent to 8 mod 16). Without this, the compiler's 16-byte-aligned stack
/// slots (movaps/movdqa) fault with #GP inside worker threads -- e.g. Servo's
/// Script thread, whose SpiderMonkey SIMD string routines spill __m128 locals.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
unsafe extern "C" fn thread_entry_shim() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",       // force 16-byte alignment (RSP == 0 mod 16)
        "call {trampoline}",  // call => trampoline entry RSP == 8 mod 16 (ABI)
        "ud2",                // the trampoline never returns
        trampoline = sym thread_entry_trampoline,
    );
}

/// AAPCS64 thread entry stub entered via `context_switch` (`sp` is already 16B-aligned,
/// `x19` holds `start_routine`, `x20` holds `arg`). Calls `x19(x20)` and passes its
/// return value `x0` directly to `pthread_exit`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
unsafe extern "C" fn thread_entry_shim() -> ! {
    core::arch::naked_asm!(
        "mov x29, xzr",
        "mov x30, xzr",
        "mov x0, x20",
        "blr x19",
        "bl {exit_fn}",
        "wfe",
        "b .",
        exit_fn = sym pthread_exit,
    );
}

#[inline]
unsafe fn transition_slot_on_exit(slot: usize, retval: *mut u8) {
    if slot >= MAX_THREADS {
        return;
    }
    THREAD_RESULTS[slot] = retval;
    if TCB[slot].detached.load(Ordering::Acquire) {
        TCB[slot].tid = 0;
        TCB[slot].detached.store(false, Ordering::Release);
        set_slot_state(slot, THREAD_STATE_DETACHED_EXIT);
    } else {
        set_slot_state(slot, THREAD_STATE_FINISHED);
        // Handle concurrent pthread_detach racing right after THREAD_STATE_FINISHED publish.
        if TCB[slot].detached.swap(false, Ordering::AcqRel) {
            TCB[slot].tid = 0;
            set_slot_state(slot, THREAD_STATE_DETACHED_EXIT);
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[cfg_attr(not(test), no_mangle)]
unsafe extern "C" fn thread_entry_trampoline() -> ! {
    let slot = CURRENT_SLOT;
    if crate::is_serial_verbose() {
        crate::serial_write(b"[trampoline start slot=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(slot as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" arg=");
        print_hex(TCB[slot].arg as u64);
        crate::serial_write(b"]\r\n");
    }
    let routine = TCB[slot].routine.unwrap();
    let arg = TCB[slot].arg;

    let res = routine(arg);
    transition_slot_on_exit(slot, res);
    if crate::is_serial_verbose() {
        crate::serial_write(b"[thread exit slot=");
        let mut buf2 = [0u8; 10];
        let s2 = crate::format_u32(slot as u32, &mut buf2);
        crate::serial_write(s2);
        crate::serial_write(b" res=");
        print_hex(res as u64);
        crate::serial_write(b"]\r\n");
    }
    loop {
        schedule();
    }
}

/// Mark the current thread as finished and yield to the next ready thread.
///
/// # Safety
/// Never returns; caller must hold a valid `CURRENT_SLOT` context.
pub unsafe fn kill_current_thread() -> ! {
    crate::serial_write(b"[thread killed] slot=");
    let mut buf = [0u8; 10];
    let s = crate::format_u32(CURRENT_SLOT as u32, &mut buf);
    crate::serial_write(s);
    crate::serial_write(b"\r\n");
    transition_slot_on_exit(CURRENT_SLOT, core::ptr::null_mut());
    loop {
        schedule();
    }
}

/// C-callable wrapper for `kill_current_thread`, used by interrupt handlers.
///
/// # Safety
/// Never returns; terminates the active bare-metal pthread slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_kill_current_thread() -> ! {
    kill_current_thread()
}

/// Spawns a cooperative worker pthread with a 4 KiB-guarded stack and Variant-II TLS block.
///
/// # Safety
/// `thread`, if non-null, must point to a writable `PthreadT`; `start_routine` must be valid.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_create(
    thread: *mut PthreadT,
    _attr: *const u8,
    start_routine: extern "C" fn(*mut u8) -> *mut u8,
    arg: *mut u8,
) -> i32 {
    crate::serial_debug_log(b"[pthread] create ENTER\r\n");
    if TCB[0].state.load(Ordering::Acquire) == THREAD_STATE_EMPTY {
        set_slot_state(0, THREAD_STATE_RUNNING);
    }
    let raw_seq = NEXT_THREAD_ID.fetch_add(1, Ordering::SeqCst);
    let hint = (raw_seq % MAX_THREADS).max(1);
    let mut chosen_slot: Option<usize> = None;
    let cur_slot = CURRENT_SLOT;
    for offset in 0..(MAX_THREADS - 1) {
        let cand = 1 + ((hint - 1 + offset) % (MAX_THREADS - 1));
        if cand == cur_slot {
            continue;
        }
        let st = TCB[cand].state.load(Ordering::Acquire);
        // Never steal unjoined THREAD_STATE_FINISHED slots; only EMPTY or reaped DETACHED_EXIT.
        if matches!(st, THREAD_STATE_EMPTY | THREAD_STATE_DETACHED_EXIT) {
            match TCB[cand].state.compare_exchange(
                st,
                THREAD_STATE_CLAIMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_prev) => {
                    chosen_slot = Some(cand);
                    break;
                }
                Err(_raced) => continue,
            }
        }
    }
    let Some(slot) = chosen_slot else {
        crate::serial_write(b"[pthread] create EAGAIN all slots active\r\n");
        return EAGAIN;
    };
    let start_detached = !_attr.is_null()
        && core::ptr::read_unaligned(_attr as *const i32) == PTHREAD_CREATE_DETACHED;
    TCB[slot].detached.store(start_detached, Ordering::Release);
    THREAD_RESULTS[slot] = core::ptr::null_mut();
    let tid = ((raw_seq / MAX_THREADS) + 1) * MAX_THREADS + slot;
    if !thread.is_null() {
        *thread = tid;
    }
    if crate::is_serial_verbose() {
        crate::serial_write(b"[pthread] create tid=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(tid as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" th=");
        print_hex(thread as u64);
        crate::serial_write(b" attr=");
        print_hex(_attr as u64);
        crate::serial_write(b" r=");
        print_hex(start_routine as usize as u64);
        crate::serial_write(b"\r\n");
    }

    #[cfg(all(not(test), target_arch = "x86_64"))]
    arm_stack_guard_page(THREAD_STACKS[slot].0.as_ptr() as usize);

    let tp = init_slot_tls_block(slot);
    TCB[slot].fs_base = tp;
    TCB[slot].tid = tid;
    TCB[slot].routine = Some(start_routine);
    TCB[slot].arg = arg;
    let tls_key_bound = MAX_USED_TLS_KEY.min(MAX_TLS_KEYS);
    for val in &mut TCB[slot].tls_values[..tls_key_bound] {
        *val = core::ptr::null_mut();
    }

    let stack_top_ptr =
        ((THREAD_STACKS[slot].0.as_mut_ptr() as usize + THREAD_STACK_SIZE) & !0xf) as *mut u64;
    #[cfg(target_arch = "aarch64")]
    {
        TCB[slot].sp = pthread_futex::init_aarch64_context_frame(
            stack_top_ptr,
            thread_entry_shim as *const () as usize as u64,
            start_routine as usize as u64,
            arg as usize as u64,
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        let entry = thread_entry_shim as *const () as usize as u64;
        #[cfg(not(target_arch = "x86_64"))]
        let entry = thread_entry_trampoline as *const () as usize as u64;
        *stack_top_ptr.sub(1) = entry;
        *stack_top_ptr.sub(2) = 0;
        *stack_top_ptr.sub(3) = 0;
        *stack_top_ptr.sub(4) = 0;
        *stack_top_ptr.sub(5) = 0;
        *stack_top_ptr.sub(6) = 0;
        *stack_top_ptr.sub(7) = 0;
        TCB[slot].sp = stack_top_ptr.sub(7) as u64;
    }
    WCHAN_TABLE.0[slot].store(0, Ordering::Release);
    set_slot_state(slot, THREAD_STATE_READY);
    0
}

#[inline]
pub(crate) fn is_thread_join_pending(state: u32) -> bool {
    state == THREAD_STATE_READY
        || state == THREAD_STATE_RUNNING
        || state == THREAD_STATE_BLOCKED
        || state == THREAD_STATE_CLAIMED
}

/// Waits for `thread` to finish and optionally stores its return pointer into `*retval`.
///
/// # Safety
/// `retval`, when non-null, must point to a writable `*mut u8`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_join(thread: PthreadT, retval: *mut *mut u8) -> i32 {
    if thread == 0 {
        return crate::errno_impl::ESRCH;
    }
    let slot = thread % MAX_THREADS;
    if slot == 0
        || slot >= MAX_THREADS
        || matches!(
            TCB[slot].state.load(Ordering::Acquire),
            THREAD_STATE_EMPTY | THREAD_STATE_DETACHED_EXIT
        )
        || TCB[slot].tid != thread
    {
        return crate::errno_impl::ESRCH;
    }
    if TCB[slot].detached.load(Ordering::Acquire) {
        return crate::errno_impl::EINVAL;
    }
    #[cfg(not(test))]
    if slot == CURRENT_SLOT && CURRENT_TID == thread {
        return crate::errno_impl::EDEADLK;
    }
    if crate::is_serial_verbose() {
        crate::serial_write(b"[join target=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(slot as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b"]\r\n");
    }
    while core::ptr::read_volatile(core::ptr::addr_of!(TCB[slot].tid)) == thread
        && is_thread_join_pending(TCB[slot].state.load(Ordering::Acquire))
    {
        core::hint::spin_loop();
        schedule();
    }
    if core::ptr::read_volatile(core::ptr::addr_of!(TCB[slot].tid)) != thread {
        return crate::errno_impl::ESRCH;
    }
    crate::serial_debug_log(b"[join done]\r\n");
    if !retval.is_null() {
        *retval = THREAD_RESULTS[slot];
    }
    TCB[slot].tid = 0;
    TCB[slot].detached.store(false, Ordering::Release);
    THREAD_RESULTS[slot] = core::ptr::null_mut();
    set_slot_state(slot, THREAD_STATE_EMPTY);
    0
}

/// Marks `thread` detached, immediately freeing its slot if it already reached `FINISHED`.
///
/// # Safety
/// Safe atomic TCB state transition.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_detach(thread: PthreadT) -> i32 {
    if thread == 0 {
        return crate::errno_impl::ESRCH;
    }
    let slot = thread % MAX_THREADS;
    if slot == 0
        || slot >= MAX_THREADS
        || matches!(
            TCB[slot].state.load(Ordering::Acquire),
            THREAD_STATE_EMPTY | THREAD_STATE_DETACHED_EXIT
        )
        || TCB[slot].tid != thread
    {
        return crate::errno_impl::ESRCH;
    }
    if TCB[slot].detached.swap(true, Ordering::AcqRel) {
        return crate::errno_impl::EINVAL;
    }
    match TCB[slot].state.compare_exchange(
        THREAD_STATE_FINISHED,
        THREAD_STATE_EMPTY,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_prev) => {
            TCB[slot].tid = 0;
            TCB[slot].detached.store(false, Ordering::Release);
            THREAD_RESULTS[slot] = core::ptr::null_mut();
            0
        }
        Err(_still_running) => 0,
    }
}

/// Queries the calling thread's TLS self-pointer or fallback TID.
///
/// # Safety
/// Requires initialized `%fs:0` (on `x86_64`) or `tpidr_el0` (on `aarch64`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_self() -> PthreadT {
    #[cfg(target_arch = "x86_64")]
    {
        let tp: usize;
        core::arch::asm!("mov {}, fs:0", out(reg) tp, options(nomem, nostack, preserves_flags));
        if tp != 0 {
            return tp as PthreadT;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tp: usize;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack));
        if tp != 0 {
            return tp as PthreadT;
        }
    }
    CURRENT_TID as PthreadT
}

/// Stores `_retval` and terminates the calling pthread slot without returning.
///
/// # Safety
/// Must be called from an active pthread context.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_exit(_retval: *mut u8) -> ! {
    crate::serial_write(b"\r\n[pthread_exit] slot=");
    let mut buf = [0u8; 10];
    let s = crate::format_u32(CURRENT_SLOT as u32, &mut buf);
    crate::serial_write(s);
    crate::serial_write(b"\r\n");
    transition_slot_on_exit(CURRENT_SLOT, _retval);
    loop {
        schedule();
    }
}

mod pthread_cond_sem;
mod pthread_futex;
mod pthread_sync;
#[cfg(test)]
mod pthread_tests;
pub use pthread_cond_sem::*;
pub use pthread_futex::*;
pub use pthread_sync::*;
