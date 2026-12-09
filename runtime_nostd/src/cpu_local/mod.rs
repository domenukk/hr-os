//! Per-CPU `CpuLocal` state (`%gs` / `swapgs` on `x86_64`), hardware fences, CSPRNG entropy,
//! `SMAP` `stac`/`clac` gates, live CPU security attestation (`hr_cpu_security_flags`),
//! microkernel vs. POSIX syscall routing, and hardware IRQ hook delivery.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;
#[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

#[cfg(target_arch = "x86_64")]
use libhr_common::kernel_layout::CPU_LOCAL_ENTRY_SIZE;
#[cfg(all(target_os = "none", not(test)))]
use libhr_common::kernel_layout::{CPU_SEC_NXE, CPU_SEC_PGE, CPU_SEC_SWAPGS_GUARDED};
use libhr_common::{
    kernel_layout::{
        ABI_HROS_MICROKERNEL, ABI_POSIX_COMPAT, CPU_SEC_IOPB_LOCKED, CPU_SEC_KPTI_TTBR1,
        CPU_SEC_NULL_UNMAPPED, CPU_SEC_SMAP, CPU_SEC_SMEP, CPU_SEC_UMIP, CPU_SEC_WP,
        CPU_SEC_WX_CLEAN, MEM_CPU_LOCAL_TABLE,
    },
    syscall::{EINVAL, ENOSYS, SYS_EXIT},
};

use crate::paging::{CANONICAL_LOWER_HALF_LIMIT, MAX_SMP_CPUS};

/// MSR indices on `x86_64`.
#[cfg(target_arch = "x86_64")]
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
#[cfg(target_arch = "x86_64")]
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
#[cfg(target_arch = "x86_64")]
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
#[cfg(target_arch = "x86_64")]
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Architectural control-register bitmasks on `x86_64`.
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR0_WP_BIT: u64 = 1 << 16;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const EFER_NXE_BIT: u64 = 1 << 11;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR4_PGE_BIT: u64 = 1 << 7;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR4_UMIP_BIT: u64 = 1 << 11;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR4_FSGSBASE_BIT: u64 = 1 << 16;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR4_SMEP_BIT: u64 = 1 << 20;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
const CR4_SMAP_BIT: u64 = 1 << 21;

/// Architectural `SCTLR_EL1` and `ID_AA64MMFR1_EL1` bitmasks on `aarch64`.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const SCTLR_EL1_M_BIT: u64 = 1 << 0;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const SCTLR_EL1_WXN_BIT: u64 = 1 << 19;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const SCTLR_EL1_SPAN_BIT: u64 = 1 << 23;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const ID_AA64MMFR1_PAN_SHIFT: u64 = 20;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const ID_AA64MMFR1_PAN_MASK: u64 = 0xF;

#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
const AARCH64_PAN_UNKNOWN: u8 = 0;
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
const AARCH64_PAN_UNSUPPORTED: u8 = 1;
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
const AARCH64_PAN_SUPPORTED: u8 = 2;

#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
static AARCH64_PAN_STATE: AtomicU8 = AtomicU8::new(AARCH64_PAN_UNKNOWN);

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline]
const fn aarch64_id_has_feat_pan(id_aa64mmfr1_el1: u64) -> bool {
    ((id_aa64mmfr1_el1 >> ID_AA64MMFR1_PAN_SHIFT) & ID_AA64MMFR1_PAN_MASK) != 0
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline]
const fn aarch64_pan_smap_enforced(mmu_on: bool, id_aa64mmfr1_el1: u64, sctlr_el1: u64) -> bool {
    mmu_on && aarch64_id_has_feat_pan(id_aa64mmfr1_el1) && (sctlr_el1 & SCTLR_EL1_SPAN_BIT) == 0
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const TCR_EL1_EPD1_BIT: u64 = 1 << 23;
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
const TCR_EL1_T1SZ_SHIFT: u64 = 16;
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
const TCR_EL1_T1SZ_MASK: u64 = 0x3F;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const TTBR1_EL1_BADDR_MASK: u64 = 0xFFFF_FFFF_F000;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const AARCH64_TTBR1_VA_BASE: u64 = 0xFFFF_FF80_0000_0000;

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline]
const fn aarch64_ttbr1_configured(mmu_on: bool, tcr_el1: u64, ttbr1_el1: u64) -> bool {
    mmu_on && (tcr_el1 & TCR_EL1_EPD1_BIT) == 0 && (ttbr1_el1 & TTBR1_EL1_BADDR_MASK) != 0
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline]
const fn aarch64_ttbr1_kpti_isolated(
    mmu_on: bool,
    tcr_el1: u64,
    ttbr1_el1: u64,
    kernel_pc: u64,
) -> bool {
    aarch64_ttbr1_configured(mmu_on, tcr_el1, ttbr1_el1) && kernel_pc >= AARCH64_TTBR1_VA_BASE
}

#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
static AARCH64_TTBR1_LOGGED: AtomicBool = AtomicBool::new(false);

/// Emits a one-time boot diagnostic when `TTBR1_EL1` is active (`EPD1=0`) without falsely
/// attesting `CPU_SEC_KPTI_TTBR1` while the kernel still executes in lower-half `TTBR0_EL1`.
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
pub(crate) unsafe fn log_aarch64_ttbr1_status_once() {
    let (sctlr, tcr, ttbr1): (u64, u64, u64);
    asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack, preserves_flags));
    let mmu_on = (sctlr & SCTLR_EL1_M_BIT) != 0;
    if aarch64_ttbr1_configured(mmu_on, tcr, ttbr1)
        && !AARCH64_TTBR1_LOGGED.swap(true, Ordering::AcqRel)
    {
        let t1sz = (tcr >> TCR_EL1_T1SZ_SHIFT) & TCR_EL1_T1SZ_MASK;
        for &b in b"[AARCH64-MMU] TTBR1_EL1 configured (EPD1=0, T1SZ=" {
            crate::hw_io::serial_putchar(b);
        }
        crate::hw_io::print_num_serial(t1sz as i64);
        for &b in b")\r\n" {
            crate::hw_io::serial_putchar(b);
        }
    }
}

/// Probes and caches `ID_AA64MMFR1_EL1[23:20] != 0` (`FEAT_PAN`) on `aarch64`.
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
#[inline]
unsafe fn aarch64_has_feat_pan() -> bool {
    match AARCH64_PAN_STATE.load(Ordering::Acquire) {
        AARCH64_PAN_SUPPORTED => true,
        AARCH64_PAN_UNSUPPORTED => false,
        _ => {
            let mmfr1: u64;
            asm!(
                "mrs {}, id_aa64mmfr1_el1",
                out(reg) mmfr1,
                options(nomem, nostack, preserves_flags)
            );
            let supported = aarch64_id_has_feat_pan(mmfr1);
            AARCH64_PAN_STATE.store(
                if supported {
                    AARCH64_PAN_SUPPORTED
                } else {
                    AARCH64_PAN_UNSUPPORTED
                },
                Ordering::Release,
            );
            supported
        }
    }
}

/// Per-CPU hardware supervisor block referenced by `%gs` in Ring 0 (`IA32_GS_BASE`) and
/// parked in `IA32_KERNEL_GS_BASE` while executing in Ring 3 (`swapgs`).
///
/// Field offsets `0x00..0x78` are ABI-pinned for `boot/boot.s` and naked trap/IRQ stubs.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct CpuLocal {
    /// `0x00`: Active Ring-0 syscall/trap stack top (synchronized with `TSS.rsp0`).
    pub kernel_rsp0: u64,
    /// `0x08`: Per-CPU scratch slot holding untrusted user `%rsp` on `syscall` entry.
    pub user_rsp_scratch: u64,
    /// `0x10`: Ring-0 `IA32_FS_BASE` thread pointer for this CPU.
    pub kernel_fs_base: u64,
    /// `0x18`: Saved lower-canonical Ring-3 `IA32_FS_BASE` (never leaks `kernel_fs_base`).
    pub user_fs_base: u64,
    /// `0x20`: Self-address `&CPU_LOCALS[cpu_id]` for `O(1)` `%gs:32` reads.
    pub self_ptr: u64,
    /// `0x28`: Logical CPU index in `0..MAX_SMP_CPUS`.
    pub cpu_id: u64,
    /// `0x30`: Active PID executing on this CPU.
    pub current_pid: i64,
    /// `0x38`: Active syscall ABI mode (`0 = ABI_POSIX_COMPAT`, `1 = ABI_HROS_MICROKERNEL`).
    pub abi_mode: u64,
    /// `0x40`: Non-zero while executing an isolated Ring-3 context on this CPU.
    pub ring3_depth: u64,
    /// `0x48`: Physical address of active `user_pml4` (`0` when running kernel-only).
    pub active_user_pml4: u64,
    /// `0x50`: Saved clean supervisor `KERNEL_PML4` for this CPU.
    pub saved_kernel_pml4: u64,
    /// `0x58`: Exit status or fault vector (`-(1000 + vec)`) for `hr_ring3_run_blob`.
    pub blob_exit_code: i64,
    /// `0x60`: Non-zero while `hr_ring3_run_blob` has an armed supervisor recovery frame.
    pub blob_jmp_armed: u64,
    /// `0x68`: Non-zero when `hr_ring3_run_blob` terminated via hardware exception.
    pub blob_faulted: u64,
    /// `0x70`: Pointer to this CPU's 64-byte `MEM_CPU_LOCAL_TABLE` entry (`0` until set).
    pub legacy_gs_table_base: u64,
    /// `0x78`: Re-entrancy guard for hardware IRQ callbacks on this CPU.
    pub irq_in_progress: u64,
    /// `0x80`: Physical CR3 of the minimal KPTI user shadow `PML4` (`0` when running kernel-only).
    pub user_kpti_cr3: u64,
    /// `0x88`: Physical CR3 of the full supervisor/process `PML4` restored on Ring-3 -> Ring-0 entry.
    pub kernel_cr3: u64,
    /// `0x90..0xC0`: Cacheline alignment padding to 192 bytes (`3 * 64 B`).
    _kpti_pad: [u64; 6],
}

impl CpuLocal {
    pub const fn zeroed() -> Self {
        Self {
            kernel_rsp0: 0,
            user_rsp_scratch: 0,
            kernel_fs_base: 0,
            user_fs_base: 0,
            self_ptr: 0,
            cpu_id: 0,
            current_pid: 0,
            abi_mode: ABI_POSIX_COMPAT as u64,
            ring3_depth: 0,
            active_user_pml4: 0,
            saved_kernel_pml4: 0,
            blob_exit_code: 0,
            blob_jmp_armed: 0,
            blob_faulted: 0,
            legacy_gs_table_base: 0,
            irq_in_progress: 0,
            user_kpti_cr3: 0,
            kernel_cr3: 0,
            _kpti_pad: [0; 6],
        }
    }
}

/// Total byte span of `CPU_LOCALS[0..MAX_SMP_CPUS]` (`16 * 192 = 3072` bytes).
pub(crate) const CPU_LOCALS_TOTAL_BYTES: usize = core::mem::size_of::<[CpuLocal; MAX_SMP_CPUS]>();

const _: () = {
    assert!(core::mem::size_of::<CpuLocal>() == 192);
    assert!(core::mem::align_of::<CpuLocal>() == 64);
    assert!(CPU_LOCALS_TOTAL_BYTES == 3072);
    assert!(core::mem::offset_of!(CpuLocal, kernel_rsp0) == 0x00);
    assert!(core::mem::offset_of!(CpuLocal, user_rsp_scratch) == 0x08);
    assert!(core::mem::offset_of!(CpuLocal, kernel_fs_base) == 0x10);
    assert!(core::mem::offset_of!(CpuLocal, user_fs_base) == 0x18);
    assert!(core::mem::offset_of!(CpuLocal, self_ptr) == 0x20);
    assert!(core::mem::offset_of!(CpuLocal, cpu_id) == 0x28);
    assert!(core::mem::offset_of!(CpuLocal, current_pid) == 0x30);
    assert!(core::mem::offset_of!(CpuLocal, abi_mode) == 0x38);
    assert!(core::mem::offset_of!(CpuLocal, ring3_depth) == 0x40);
    assert!(core::mem::offset_of!(CpuLocal, active_user_pml4) == 0x48);
    assert!(core::mem::offset_of!(CpuLocal, saved_kernel_pml4) == 0x50);
    assert!(core::mem::offset_of!(CpuLocal, blob_exit_code) == 0x58);
    assert!(core::mem::offset_of!(CpuLocal, blob_jmp_armed) == 0x60);
    assert!(core::mem::offset_of!(CpuLocal, blob_faulted) == 0x68);
    assert!(core::mem::offset_of!(CpuLocal, legacy_gs_table_base) == 0x70);
    assert!(core::mem::offset_of!(CpuLocal, irq_in_progress) == 0x78);
    assert!(core::mem::offset_of!(CpuLocal, user_kpti_cr3) == 0x80);
    assert!(core::mem::offset_of!(CpuLocal, kernel_cr3) == 0x88);
};

#[no_mangle]
pub static mut CPU_LOCALS: [CpuLocal; MAX_SMP_CPUS] = [CpuLocal::zeroed(); MAX_SMP_CPUS];

/// Atomic count of online CPUs (BSP starts online at `1`; each brought-up AP increments by `1`).
pub static ONLINE_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);

/// Monotonic kernel timer ticks incremented on every timer IRQ (even while `blob_jmp_armed != 0`).
static MONOTONIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);

/// Lock-free per-CPU preemption / LAPIC timer tick counters.
static CPU_PREEMPT_TICKS: [AtomicU64; MAX_SMP_CPUS] = [const { AtomicU64::new(0) }; MAX_SMP_CPUS];

/// Returns the atomic count of online SMP CPUs (`>= 1`).
#[no_mangle]
pub extern "C" fn hr_smp_online_cpu_count() -> i64 {
    ONLINE_CPU_COUNT.load(Ordering::Acquire) as i64
}

/// Returns the monotonic kernel timer tick counter (increments even during Ring-3 blob/ELF runs).
#[no_mangle]
pub extern "C" fn hr_monotonic_timer_ticks() -> i64 {
    MONOTONIC_TIMER_TICKS.load(Ordering::Relaxed) as i64
}

/// Returns the lock-free preemption timer tick count for logical `cpu_id` (`0..MAX_SMP_CPUS`).
#[no_mangle]
pub extern "C" fn hr_cpu_preempt_ticks(cpu_id: i64) -> i64 {
    if cpu_id < 0 || (cpu_id as usize) >= MAX_SMP_CPUS {
        return 0;
    }
    CPU_PREEMPT_TICKS[cpu_id as usize].load(Ordering::Relaxed) as i64
}

/// Atomically bumps the preemption timer tick count for `cpu_id`.
#[inline]
pub(crate) fn record_cpu_preempt_tick(cpu_id: usize) {
    if cpu_id < MAX_SMP_CPUS {
        CPU_PREEMPT_TICKS[cpu_id].fetch_add(1, Ordering::Relaxed);
    }
}

/// `true` once BSP per-CPU `IA32_GS_BASE` points to `CPU_LOCALS[0]`.
pub static CPU_LOCAL_GS_READY: AtomicBool = AtomicBool::new(false);

/// `true` when hardware `CR4.SMAP` was enabled during boot CPU hardening.
#[no_mangle]
pub static SMAP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// `true` when `XCR0.AVX` (bit 2) was enabled during boot so Ring-3 entry can execute `vzeroall`.
#[no_mangle]
pub static AVX_ACTIVE: AtomicBool = AtomicBool::new(false);

static IRQ_HOOK_FN: AtomicUsize = AtomicUsize::new(0);
/// Gates bare-metal HR-OS IRQ callbacks (`hr_kernel_timer_tick` / `irq_deliver`) until kernel
/// tables and scheduler state have been initialized (prevents early UEFI/OVMF PIT IRQ0 `#PF`).
static KERNEL_IRQ_HOOKS_READY: AtomicBool = AtomicBool::new(false);

/// Marks the kernel tables & scheduler ready to receive `hr_kernel_timer_tick` / `irq_deliver`.
#[inline]
pub(crate) fn mark_kernel_irq_hooks_ready() {
    KERNEL_IRQ_HOOKS_READY.store(true, Ordering::Release);
}

#[inline]
pub(crate) fn kernel_irq_hooks_ready() -> bool {
    KERNEL_IRQ_HOOKS_READY.load(Ordering::Acquire)
}

pub type IrqHookFn = unsafe extern "C" fn(i64);

#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".weak syscall",
    ".weak syscall_dispatch",
    ".weak irq_deliver",
);

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static syscall: *const u8;
    #[linkage = "weak"]
    static syscall_dispatch: *const u8;
    #[linkage = "weak"]
    static irq_deliver: *const u8;
}

#[cfg(test)]
pub(crate) static TEST_SYSCALL_DISPATCH_FN: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static TEST_POSIX_SYSCALL_FN: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn write_msr(msr: u32, val: u64) {
    let low = val as u32;
    let high = (val >> 32) as u32;
    asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") low,
        in("edx") high,
        options(nostack, preserves_flags)
    );
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") low,
        out("edx") high,
        options(nomem, nostack, preserves_flags)
    );
    ((high as u64) << 32) | (low as u64)
}

/// Returns a raw mutable pointer to the calling CPU's `CpuLocal` slot.
#[inline(always)]
pub(crate) unsafe fn current_cpu_local_ptr() -> *mut CpuLocal {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    if CPU_LOCAL_GS_READY.load(Ordering::Relaxed) {
        let self_ptr: u64;
        asm!(
            "mov {}, gs:[0x20]",
            out(reg) self_ptr,
            options(nostack, readonly, preserves_flags)
        );
        if is_cpu_local_ptr(self_ptr) {
            return self_ptr as *mut CpuLocal;
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        let tpidr_el1: u64;
        asm!(
            "mrs {}, tpidr_el1",
            out(reg) tpidr_el1,
            options(nomem, nostack, preserves_flags)
        );
        if is_cpu_local_ptr(tpidr_el1) {
            return tpidr_el1 as *mut CpuLocal;
        }
    }
    (&raw mut CPU_LOCALS).cast::<CpuLocal>()
}

/// Returns `true` iff `addr` points to a valid `CpuLocal` slot in `CPU_LOCALS`.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_os = "none",
    not(test)
))]
#[inline(always)]
pub(crate) fn is_cpu_local_ptr(addr: u64) -> bool {
    let base = (&raw const CPU_LOCALS) as usize as u64;
    let size = core::mem::size_of::<[CpuLocal; MAX_SMP_CPUS]>() as u64;
    let stride = core::mem::size_of::<CpuLocal>() as u64;
    addr >= base && addr < base + size && (addr - base).is_multiple_of(stride)
}

/// Binds `TPIDR_EL1` on an AArch64 PE to `CPU_LOCALS[cpu_idx]`.
#[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
pub(crate) unsafe fn bind_aarch64_cpu_local(cpu_idx: usize, legacy_table_entry: u64) {
    if cpu_idx >= MAX_SMP_CPUS {
        return;
    }
    let slot = (&raw mut CPU_LOCALS).cast::<CpuLocal>().add(cpu_idx);
    let self_addr = slot as usize as u64;
    core::ptr::write_volatile(&raw mut (*slot).self_ptr, self_addr);
    core::ptr::write_volatile(&raw mut (*slot).cpu_id, cpu_idx as u64);
    core::ptr::write_volatile(&raw mut (*slot).legacy_gs_table_base, legacy_table_entry);
    asm!("msr tpidr_el1, {}", in(reg) self_addr, options(nomem, nostack, preserves_flags));
}

/// Returns the calling CPU's logical index (`0..MAX_SMP_CPUS`) from `CpuLocal` without `CPUID`.
#[inline(always)]
pub(crate) fn current_cpu_id() -> usize {
    unsafe {
        let ptr = current_cpu_local_ptr();
        let id = core::ptr::read_volatile(&raw const (*ptr).cpu_id) as usize;
        if id < MAX_SMP_CPUS {
            id
        } else {
            0
        }
    }
}

/// Initializes BSP `CPU_LOCALS[0]`, sets `IA32_GS_BASE = &CPU_LOCALS[0]` and
/// `IA32_KERNEL_GS_BASE = 0`, and records hardware `SMAP`/`AVX` state.
///
/// # Safety
/// Must be invoked once at CPL=0 during early `boot/boot.s` initialization.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_init_bsp_cpu_local(
    kernel_fs_base: u64,
    initial_rsp0: u64,
    smap_enabled: u64,
    avx_enabled: u64,
) {
    let bsp = (&raw mut CPU_LOCALS).cast::<CpuLocal>();
    let self_addr = bsp as usize as u64;
    let fallback_rsp0 = crate::gdt::emergency_kernel_stack_top();
    let rsp0 = if initial_rsp0 >= 0x1000 {
        initial_rsp0 & !0xF
    } else {
        fallback_rsp0 & !0xF
    };
    core::ptr::write_volatile(&raw mut (*bsp).kernel_rsp0, rsp0);
    core::ptr::write_volatile(&raw mut (*bsp).user_rsp_scratch, 0);
    core::ptr::write_volatile(&raw mut (*bsp).kernel_fs_base, kernel_fs_base);
    core::ptr::write_volatile(&raw mut (*bsp).user_fs_base, 0);
    core::ptr::write_volatile(&raw mut (*bsp).self_ptr, self_addr);
    core::ptr::write_volatile(&raw mut (*bsp).cpu_id, 0);
    core::ptr::write_volatile(&raw mut (*bsp).current_pid, 0);
    core::ptr::write_volatile(&raw mut (*bsp).abi_mode, ABI_POSIX_COMPAT as u64);
    core::ptr::write_volatile(&raw mut (*bsp).ring3_depth, 0);
    core::ptr::write_volatile(&raw mut (*bsp).active_user_pml4, 0);
    core::ptr::write_volatile(&raw mut (*bsp).blob_exit_code, 0);
    core::ptr::write_volatile(&raw mut (*bsp).blob_jmp_armed, 0);
    core::ptr::write_volatile(&raw mut (*bsp).blob_faulted, 0);
    core::ptr::write_volatile(&raw mut (*bsp).legacy_gs_table_base, 0);
    core::ptr::write_volatile(&raw mut (*bsp).irq_in_progress, 0);
    core::ptr::write_volatile(&raw mut (*bsp).user_kpti_cr3, 0);
    core::ptr::write_volatile(&raw mut (*bsp).kernel_cr3, 0);

    crate::paging::KERNEL_FS_BASE_SAVED.store(kernel_fs_base, Ordering::Release);
    SMAP_ACTIVE.store(smap_enabled != 0, Ordering::Release);
    AVX_ACTIVE.store(avx_enabled != 0, Ordering::Release);

    #[cfg(all(target_os = "none", not(test)))]
    {
        let cr3 = (crate::hw_io::hr_read_cr3() as u64) & crate::paging::PHYS_ADDR_MASK;
        core::ptr::write_volatile(&raw mut (*bsp).saved_kernel_pml4, cr3);
        core::ptr::write_volatile(&raw mut (*bsp).kernel_cr3, cr3);
        write_msr(MSR_IA32_GS_BASE, self_addr);
        write_msr(MSR_IA32_KERNEL_GS_BASE, 0);
    }
    CPU_LOCAL_GS_READY.store(true, Ordering::Release);
}

/// Binds an SMP CPU (or BSP) to its `CPU_LOCALS[cpu_idx]` block and associates its 64-byte
/// `MEM_CPU_LOCAL_TABLE` entry without ever allowing callers to overwrite hardware `IA32_GS_BASE`
/// with a non-`CpuLocal` address.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn bind_legacy_gs_table_base(base: u64) -> bool {
    if !crate::paging::is_canonical_addr_pub(base) || base < 0x1000 {
        return false;
    }
    let tbl_start = MEM_CPU_LOCAL_TABLE as u64;
    let tbl_span = (MAX_SMP_CPUS * CPU_LOCAL_ENTRY_SIZE) as u64;
    let slot_ptr = if base >= tbl_start
        && base < tbl_start + tbl_span
        && (base - tbl_start).is_multiple_of(CPU_LOCAL_ENTRY_SIZE as u64)
    {
        let cpu_idx = ((base - tbl_start) / (CPU_LOCAL_ENTRY_SIZE as u64)) as usize;
        let p = (&raw mut CPU_LOCALS).cast::<CpuLocal>().add(cpu_idx);
        let self_addr = p as usize as u64;
        if core::ptr::read_volatile(&raw const (*p).self_ptr) != self_addr {
            core::ptr::write_volatile(&raw mut (*p).self_ptr, self_addr);
            core::ptr::write_volatile(&raw mut (*p).cpu_id, cpu_idx as u64);
            let cur_rsp0 = crate::gdt::get_tss_rsp0();
            let rsp0 = if cur_rsp0 >= 0x1000 {
                cur_rsp0
            } else {
                crate::gdt::emergency_kernel_stack_top()
            };
            core::ptr::write_volatile(&raw mut (*p).kernel_rsp0, rsp0);
            let kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
            core::ptr::write_volatile(&raw mut (*p).kernel_fs_base, kfs);
        }
        #[cfg(all(target_os = "none", not(test)))]
        {
            write_msr(MSR_IA32_GS_BASE, self_addr);
            write_msr(MSR_IA32_KERNEL_GS_BASE, 0);
            CPU_LOCAL_GS_READY.store(true, Ordering::Release);
        }
        p
    } else {
        current_cpu_local_ptr()
    };

    core::ptr::write_volatile(&raw mut (*slot_ptr).legacy_gs_table_base, base);
    true
}

/// Synchronizes `CpuLocal.kernel_rsp0` whenever `TSS.rsp0` is updated.
#[inline]
pub(crate) unsafe fn sync_cpu_local_rsp0(rsp0: u64) {
    let local = current_cpu_local_ptr();
    if core::ptr::read_volatile(&raw const (*local).self_ptr) == 0 {
        core::ptr::write_volatile(&raw mut (*local).self_ptr, local as usize as u64);
    }
    core::ptr::write_volatile(&raw mut (*local).kernel_rsp0, rsp0);
}

/// Refreshes `SMAP_ACTIVE` and `CPU_LOCAL_GS_READY` from live `CR4` / `IA32_GS_BASE` during `hr_gdt_init`.
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
pub(crate) unsafe fn refresh_x86_security_caches() {
    let cr4: u64;
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    SMAP_ACTIVE.store((cr4 & CR4_SMAP_BIT) != 0, Ordering::Release);
    let gs = read_msr(MSR_IA32_GS_BASE);
    if !is_cpu_local_ptr(gs) {
        let kfs = read_msr(MSR_IA32_FS_BASE);
        hr_init_bsp_cpu_local(
            kfs,
            crate::gdt::get_tss_rsp0(),
            u64::from((cr4 & CR4_SMAP_BIT) != 0),
            u64::from(AVX_ACTIVE.load(Ordering::Acquire)),
        );
    } else {
        sync_cpu_local_rsp0(crate::gdt::get_tss_rsp0());
    }
}

/// Selects the Ring-3 hardware syscall ABI mode on the current CPU:
/// `0` = `ABI_POSIX_COMPAT` (default, routes to `libc_stubs::syscall`),
/// `1` = `ABI_HROS_MICROKERNEL` (routes to HR-OS `syscall_dispatch`).
#[no_mangle]
pub extern "C" fn hr_set_ring3_abi_mode(mode: i64) {
    if mode != ABI_POSIX_COMPAT && mode != ABI_HROS_MICROKERNEL {
        return;
    }
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).abi_mode, mode as u64);
    }
}

/// Returns the active Ring-3 syscall ABI mode (`0` or `1`) on the current CPU.
#[no_mangle]
pub extern "C" fn hr_get_ring3_abi_mode() -> i64 {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::read_volatile(&raw const (*local).abi_mode) as i64
    }
}

/// Records `pid` as the currently executing process on this CPU (and mirrors into the
/// legacy `MEM_CPU_LOCAL_TABLE` PID slot at `+16` when bound).
#[no_mangle]
pub extern "C" fn hr_set_current_pid(pid: i64) {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).current_pid, pid);
        let legacy = core::ptr::read_volatile(&raw const (*local).legacy_gs_table_base);
        if legacy >= 0x1000 {
            core::ptr::write_volatile((legacy as usize + 16) as *mut i64, pid);
        }
        #[cfg(all(target_os = "none", target_arch = "aarch64"))]
        {
            let aa64_slot =
                crate::hw_io::translate_addr((MEM_CPU_LOCAL_TABLE + 16) as i64) as *mut i64;
            core::ptr::write_volatile(aa64_slot, pid);
        }
    }
}

/// Returns the currently executing PID stored in this CPU's `CpuLocal` block.
#[no_mangle]
pub extern "C" fn hr_get_current_pid() -> i64 {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::read_volatile(&raw const (*local).current_pid)
    }
}

/// Returns the saved lower-canonical Ring-3 `FS_BASE` for the current CPU (never kernel `FS_BASE`).
#[no_mangle]
pub extern "C" fn hr_get_user_fs_base() -> i64 {
    unsafe {
        let local = current_cpu_local_ptr();
        let val = core::ptr::read_volatile(&raw const (*local).user_fs_base);
        if val < CANONICAL_LOWER_HALF_LIMIT {
            val as i64
        } else {
            0
        }
    }
}

/// Validates and stores a lower-canonical Ring-3 `FS_BASE` (`< 0x0000_8000_0000_0000`) into
/// `CpuLocal.user_fs_base`. Returns `0` on success or `-22` (`-EINVAL`) on non-canonical/kernel VA.
#[no_mangle]
pub extern "C" fn hr_set_user_fs_base(addr: i64) -> i64 {
    let uaddr = addr as u64;
    if uaddr >= CANONICAL_LOWER_HALF_LIMIT {
        return -EINVAL;
    }
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).user_fs_base, uaddr);
    }
    0
}

/// Returns `true` iff the current CPU is executing inside a Ring-3 context (`ring3_depth > 0`).
#[inline]
pub(crate) fn is_ring3_depth_active() -> bool {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::read_volatile(&raw const (*local).ring3_depth) != 0
    }
}

/// Returns `1` iff the current CPU is executing inside an isolated Ring-3 / EL0 context
/// (`CpuLocal.ring3_depth > 0`), or `0` otherwise.
#[cfg_attr(target_os = "none", no_mangle)]
pub extern "C" fn hr_is_ring3_context_active() -> i64 {
    i64::from(is_ring3_depth_active())
}

/// Returns `true` iff the current CPU has an armed `hr_ring3_run_blob` supervisor recovery buffer.
#[inline]
pub(crate) fn is_blob_jmp_armed() -> bool {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::read_volatile(&raw const (*local).blob_jmp_armed) != 0
    }
}

/// Returns the current CPU's active `user_pml4` if non-zero.
#[inline]
pub(crate) fn current_active_user_pml4() -> u64 {
    unsafe {
        let local = current_cpu_local_ptr();
        core::ptr::read_volatile(&raw const (*local).active_user_pml4)
    }
}

// ─── Full Hardware Memory Fence & SMAP Gates ────────────────────────────────

/// Executes a sequentially-consistent compiler fence plus an architectural full memory barrier
/// (`mfence` on `x86_64`, `dsb sy` on `aarch64`).
#[no_mangle]
pub extern "C" fn hr_hw_fence() {
    core::sync::atomic::fence(Ordering::SeqCst);
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Opens a validated Ring-0/EL1 user-memory access window (`stac` on `x86_64`, `msr pan, #0`
/// on `aarch64`) when `CR4.SMAP` / `FEAT_PAN` is active.
#[no_mangle]
pub extern "C" fn hr_smap_stac() {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    if SMAP_ACTIVE.load(Ordering::Relaxed) {
        unsafe {
            asm!("stac", options(nostack));
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    unsafe {
        if aarch64_has_feat_pan() {
            // Architectural ARMv8.1-A encoding for `msr pan, #0` (avoids needing `+pan` target feature).
            asm!(".inst 0xd500409f", options(nostack, preserves_flags));
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Closes a Ring-0/EL1 user-memory access window (`clac` on `x86_64`, `msr pan, #1`
/// on `aarch64`) when `CR4.SMAP` / `FEAT_PAN` is active.
#[no_mangle]
pub extern "C" fn hr_smap_clac() {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    if SMAP_ACTIVE.load(Ordering::Relaxed) {
        unsafe {
            asm!("clac", options(nostack));
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    unsafe {
        if aarch64_has_feat_pan() {
            // Architectural ARMv8.1-A encoding for `msr pan, #1` (avoids needing `+pan` target feature).
            asm!(".inst 0xd500419f", options(nostack, preserves_flags));
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

mod entropy;
pub(crate) mod ring3_fs_drv;
pub(crate) mod ring3_posix;
#[cfg(test)]
use entropy::chacha20_block;
pub(crate) use entropy::fill_csprng_bytes;
pub use entropy::hr_hw_entropy_u64;
pub use ring3_posix::{hr_grant_ring3_io_caps, hr_revoke_ring3_io_caps};

// ─── Live Hardware CPU Security Attestation ─────────────────────────────────

/// Reads live hardware control registers, TSS I/O permission bitmap offset, NULL-page mapping,
/// and global `W^X` state to produce a 10-bit hardware security attestation bitmask.
#[no_mangle]
pub extern "C" fn hr_cpu_security_flags() -> i64 {
    let mut flags: i64 = 0;

    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    unsafe {
        let (cr0, cr4): (u64, u64);
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let efer = read_msr(MSR_IA32_EFER);
        if (cr0 & CR0_WP_BIT) != 0 {
            flags |= CPU_SEC_WP;
        }
        if (efer & EFER_NXE_BIT) != 0 {
            flags |= CPU_SEC_NXE;
        }
        if (cr4 & CR4_SMEP_BIT) != 0 {
            flags |= CPU_SEC_SMEP;
        }
        if (cr4 & CR4_SMAP_BIT) != 0 {
            flags |= CPU_SEC_SMAP;
        }
        if (cr4 & CR4_UMIP_BIT) != 0 {
            flags |= CPU_SEC_UMIP;
        }
        if (cr4 & CR4_PGE_BIT) != 0 {
            flags |= CPU_SEC_PGE;
        }
        let iomap = core::ptr::read_unaligned(&raw const crate::gdt::TSS.iomap_base);
        if iomap >= core::mem::size_of::<crate::gdt::TaskStateSegment>() as u16 {
            flags |= CPU_SEC_IOPB_LOCKED;
        }
        let gs = read_msr(MSR_IA32_GS_BASE);
        if (cr4 & CR4_FSGSBASE_BIT) == 0
            && CPU_LOCAL_GS_READY.load(Ordering::Acquire)
            && is_cpu_local_ptr(gs)
        {
            flags |= CPU_SEC_SWAPGS_GUARDED;
        }
        let pml4 = crate::paging::hr_get_active_pml4();
        if pml4 != 0 && (crate::paging::hr_page_get_pte(pml4, 0) & crate::paging::PTE_PRESENT) == 0
        {
            flags |= CPU_SEC_NULL_UNMAPPED;
        }
        if pml4 != 0 && crate::paging::hr_count_rwx_pages(pml4) == 0 {
            flags |= CPU_SEC_WX_CLEAN;
        }
        if crate::paging::kpti::kpti_is_active() {
            flags |= CPU_SEC_KPTI_TTBR1;
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    unsafe {
        let (sctlr, mmfr1, vbar, cur_el, tcr, ttbr1): (u64, u64, u64, u64, u64, u64);
        asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, vbar_el1", out(reg) vbar, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, CurrentEL", out(reg) cur_el, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack, preserves_flags));
        let mmu_on = (sctlr & SCTLR_EL1_M_BIT) != 0;
        let wxn_on = (sctlr & SCTLR_EL1_WXN_BIT) != 0;
        let in_el1 = ((cur_el >> 2) & 0x3) == 1;
        if mmu_on && wxn_on {
            flags |= CPU_SEC_WP | CPU_SEC_NXE | CPU_SEC_SMEP | CPU_SEC_PGE;
        }
        if aarch64_pan_smap_enforced(mmu_on, mmfr1, sctlr) {
            flags |= CPU_SEC_SMAP;
        }
        // AArch64 has no unprivileged port I/O ISA and traps EL1 sysregs from EL0 in hardware.
        flags |= CPU_SEC_IOPB_LOCKED;
        if in_el1 {
            flags |= CPU_SEC_UMIP;
        }
        if vbar != 0 && in_el1 {
            flags |= CPU_SEC_SWAPGS_GUARDED;
        }
        let ttbr0 = crate::paging::hr_get_active_pml4();
        if ttbr0 != 0 && (crate::paging::hr_page_get_pte(ttbr0, 0) & 1) == 0 {
            flags |= CPU_SEC_NULL_UNMAPPED;
        }
        if ttbr0 != 0 && crate::paging::hr_count_rwx_pages(ttbr0) == 0 {
            flags |= CPU_SEC_WX_CLEAN;
        }
        log_aarch64_ttbr1_status_once();
        let kernel_pc = hr_cpu_security_flags as *const () as usize as u64;
        if aarch64_ttbr1_kpti_isolated(mmu_on, tcr, ttbr1, kernel_pc) {
            flags |= CPU_SEC_KPTI_TTBR1;
        }
    }

    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(test)
    )))]
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            let iomap = core::ptr::read_unaligned(&raw const crate::gdt::TSS.iomap_base);
            if iomap >= core::mem::size_of::<crate::gdt::TaskStateSegment>() as u16 {
                flags |= CPU_SEC_IOPB_LOCKED;
            }
        }
        let pml4 = crate::paging::hr_get_active_pml4();
        if pml4 != 0 && (crate::paging::hr_page_get_pte(pml4, 0) & crate::paging::PTE_PRESENT) == 0
        {
            flags |= CPU_SEC_NULL_UNMAPPED;
        }
        if pml4 != 0 && crate::paging::hr_count_rwx_pages(pml4) == 0 {
            flags |= CPU_SEC_WX_CLEAN;
        }
        if crate::paging::kpti::kpti_is_active() {
            flags |= CPU_SEC_KPTI_TTBR1;
        }
    }

    flags
}

fn write_serial_hex_min(val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    crate::hw_io::serial_putchar(b'0');
    crate::hw_io::serial_putchar(b'x');
    if val == 0 {
        crate::hw_io::serial_putchar(b'0');
        return;
    }
    let mut started = false;
    for shift in (0..16).rev() {
        let nibble = ((val >> (shift * 4)) & 0xF) as usize;
        if nibble != 0 || started {
            started = true;
            crate::hw_io::serial_putchar(HEX[nibble]);
        }
    }
}

/// Emits a backwards-compatible `[HROS-SEC]` hardware posture line over serial:
/// `[HROS-SEC] rwx_pages=0x0 cr0_wp=0x1 vma_base=0x... smep=0x1 smap=0x1 umip=0x1 iopb=0x1`.
#[no_mangle]
pub extern "C" fn hr_log_security_posture(vma_base: u64) {
    let rwx = unsafe { crate::paging::hr_count_rwx_pages(0) };
    let sec = hr_cpu_security_flags();
    let emit = |s: &[u8]| {
        for &b in s {
            crate::hw_io::serial_putchar(b);
        }
    };
    emit(b"[HROS-SEC] rwx_pages=");
    write_serial_hex_min(rwx);
    emit(b" cr0_wp=");
    write_serial_hex_min(u64::from((sec & CPU_SEC_WP) != 0));
    emit(b" vma_base=");
    write_serial_hex_min(vma_base);
    emit(b" smep=");
    write_serial_hex_min(u64::from((sec & CPU_SEC_SMEP) != 0));
    emit(b" smap=");
    write_serial_hex_min(u64::from((sec & CPU_SEC_SMAP) != 0));
    emit(b" umip=");
    write_serial_hex_min(u64::from((sec & CPU_SEC_UMIP) != 0));
    emit(b" iopb=");
    write_serial_hex_min(u64::from((sec & CPU_SEC_IOPB_LOCKED) != 0));
    emit(b"\r\n");
}

// ─── Hardware IRQ Hook & Microkernel Syscall Routing ────────────────────────

/// Registers (or clears when `0`) the microkernel hardware IRQ callback `fn(irq_num: i64)`.
#[no_mangle]
pub extern "C" fn hr_register_irq_hook(hook_fn_ptr: i64) {
    IRQ_HOOK_FN.store(hook_fn_ptr as usize, Ordering::Release);
    if hook_fn_ptr != 0 {
        mark_kernel_irq_hooks_ready();
    }
}

#[cfg(target_os = "none")]
static IRQ_DELIVER_ERR_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Invokes registered `IRQ_HOOK_FN`, optional weak `hr_kernel_timer_tick()` (when `is_timer`),
/// and optional weak `irq_deliver(irq_num)` with per-CPU re-entrancy protection.
/// Lock-free monotonic timer & per-CPU preemption tick counters always advance even while
/// `blob_jmp_armed != 0` without re-entering non-reentrant HR callbacks unsafely.
pub(crate) unsafe fn dispatch_irq_hooks(irq_num: i64, is_timer: bool) {
    if is_timer {
        MONOTONIC_TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
        record_cpu_preempt_tick(current_cpu_id());
    }
    let local = current_cpu_local_ptr();
    if core::ptr::read_volatile(&raw const (*local).irq_in_progress) != 0 {
        return;
    }
    // Skip arbitrary HR-OS scheduler timer callbacks while an isolated Ring-3 blob owns CR3
    // or before kernel tables and scheduler state have been initialized (OVMF/UEFI safety).
    let in_blob = core::ptr::read_volatile(&raw const (*local).blob_jmp_armed) != 0;
    let ready = kernel_irq_hooks_ready();
    core::ptr::write_volatile(&raw mut (*local).irq_in_progress, 1);

    let hook_addr = IRQ_HOOK_FN.load(Ordering::Acquire);
    if hook_addr != 0 && !in_blob && ready {
        let hook: IrqHookFn = core::mem::transmute(hook_addr);
        hook(irq_num);
    }

    #[cfg(target_os = "none")]
    if !in_blob && ready {
        if is_timer {
            crate::c_runtime::hr_kernel_timer_tick();
        }
        let deliver_addr = core::ptr::read_volatile(&raw const irq_deliver) as usize;
        if deliver_addr != 0 {
            let deliver_fn: unsafe extern "C" fn(i64) -> i64 = core::mem::transmute(deliver_addr);
            if deliver_fn(irq_num) < 0 {
                IRQ_DELIVER_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    core::ptr::write_volatile(&raw mut (*local).irq_in_progress, 0);
}

#[cfg(any(target_os = "none", test))]
type MicrokernelSyscallFn = unsafe extern "C" fn(i64, i64, i64, i64, i64, i64) -> i64;
#[cfg(any(target_os = "none", test))]
type PosixSyscallFn = unsafe extern "C" fn(i64, usize, usize, usize, usize, usize, usize) -> i64;

#[inline]
unsafe fn invoke_microkernel_dispatch(
    _num: i64,
    _a1: i64,
    _a2: i64,
    _a3: i64,
    _a4: i64,
    _a5: i64,
) -> Option<i64> {
    #[cfg(target_os = "none")]
    {
        let addr = core::ptr::read_volatile(&raw const syscall_dispatch) as usize;
        if addr != 0 {
            let func: MicrokernelSyscallFn = core::mem::transmute(addr);
            return Some(func(_num, _a1, _a2, _a3, _a4, _a5));
        }
        None
    }
    #[cfg(test)]
    {
        let addr = TEST_SYSCALL_DISPATCH_FN.load(Ordering::Acquire);
        if addr != 0 {
            let func: MicrokernelSyscallFn = core::mem::transmute(addr);
            return Some(func(_num, _a1, _a2, _a3, _a4, _a5));
        }
        None
    }
    #[cfg(all(not(target_os = "none"), not(test)))]
    {
        None
    }
}

#[inline]
unsafe fn invoke_posix_syscall(
    _num: i64,
    _a1: usize,
    _a2: usize,
    _a3: usize,
    _a4: usize,
    _a5: usize,
    _a6: usize,
) -> i64 {
    #[cfg(target_os = "none")]
    {
        let addr = core::ptr::read_volatile(&raw const syscall) as usize;
        if addr != 0 {
            let func: PosixSyscallFn = core::mem::transmute(addr);
            return func(_num, _a1, _a2, _a3, _a4, _a5, _a6);
        }
        -ENOSYS
    }
    #[cfg(test)]
    {
        let addr = TEST_POSIX_SYSCALL_FN.load(Ordering::Acquire);
        if addr != 0 {
            let func: PosixSyscallFn = core::mem::transmute(addr);
            return func(_num, _a1, _a2, _a3, _a4, _a5, _a6);
        }
        -ENOSYS
    }
    #[cfg(all(not(target_os = "none"), not(test)))]
    {
        -ENOSYS
    }
}

/// Unified hardware syscall dispatcher invoked by `syscall_asm_entry` (`boot/boot.s`),
/// `isr_syscall` (`int 0x80`), and `hr_aarch64_svc_handler` (`svc #0`).
///
/// # Safety
/// Must be called on a valid Ring-0/EL1 supervisor stack with kernel GS/FS state active.
#[no_mangle]
pub unsafe extern "C" fn hr_syscall_entry_dispatch(
    num: i64,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> i64 {
    let local = current_cpu_local_ptr();
    let mode = core::ptr::read_volatile(&raw const (*local).abi_mode) as i64;
    if mode == ABI_HROS_MICROKERNEL {
        if num == SYS_EXIT {
            let clean_code = (a1 as i64) & 0xFFFF_FFFF;
            let _exit_rc = invoke_microkernel_dispatch(
                num, a1 as i64, a2 as i64, a3 as i64, a4 as i64, a5 as i64,
            );
            let blob_armed = core::ptr::read_volatile(&raw const (*local).blob_jmp_armed) != 0;
            if blob_armed {
                crate::paging::ring3_blob_exit_unwind(clean_code, false);
            }
            #[cfg(all(
                target_os = "none",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            {
                let slot = crate::paging::active_proc_slot_for_current_cpu();
                crate::paging::hr_thread_return_slot(slot, clean_code);
            }
            return clean_code;
        }
        let rc = match invoke_microkernel_dispatch(
            num, a1 as i64, a2 as i64, a3 as i64, a4 as i64, a5 as i64,
        ) {
            Some(rc) => rc,
            None => -ENOSYS,
        };
        #[cfg(target_arch = "x86_64")]
        crate::paging::kpti::sync_current_cpu_kpti_if_stale();
        return rc;
    }
    if core::ptr::read_volatile(&raw const (*local).ring3_depth) != 0 {
        // Strict microkernel privilege boundary: Ring-3 / EL0t processes MUST NEVER fall through
        // into Ring-0 `libc_stubs::syscall` (which operates on supervisor heap/socket globals).
        let rc = match ring3_posix::dispatch_ring3_posix_syscall(num, a1, a2, a3, a4, a5, a6) {
            Some(rc) => rc,
            None => -ENOSYS,
        };
        #[cfg(target_arch = "x86_64")]
        crate::paging::kpti::sync_current_cpu_kpti_if_stale();
        return rc;
    }
    invoke_posix_syscall(num, a1, a2, a3, a4, a5, a6)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod kpti_and_timer_tests {
    use super::*;

    #[test]
    fn test_aarch64_ttbr1_kpti_requires_upper_half_kernel_and_epd1_clear() {
        let valid_tcr = 0x0000_0000_B519_3519;
        assert!(!aarch64_ttbr1_configured(false, valid_tcr, 0x4221_0000));
        assert!(!aarch64_ttbr1_configured(
            true,
            TCR_EL1_EPD1_BIT | 0x3519,
            0x4221_0000
        ));
        assert!(!aarch64_ttbr1_configured(true, valid_tcr, 0));
        assert!(!aarch64_ttbr1_configured(
            true,
            valid_tcr,
            0x0000_0000_0000_0FFF
        ));
        assert!(aarch64_ttbr1_configured(true, valid_tcr, 0x4221_0000));
        // Lower-half kernel execution in TTBR0_EL1 must NOT claim CPU_SEC_KPTI_TTBR1.
        assert!(!aarch64_ttbr1_kpti_isolated(
            true,
            valid_tcr,
            0x4221_0000,
            0x4008_0000
        ));
        assert!(!aarch64_ttbr1_kpti_isolated(
            true,
            valid_tcr,
            0x8221_0000,
            0x8220_0000
        ));
        // Only a true upper-half TTBR1_EL1 kernel satisfies KPTI/TTBR1 isolation.
        assert!(aarch64_ttbr1_kpti_isolated(
            true,
            valid_tcr,
            0x4221_0000,
            AARCH64_TTBR1_VA_BASE + 0x1000,
        ));
    }

    #[test]
    fn test_monotonic_and_per_cpu_timer_ticks_advance_while_blob_jmp_armed() {
        let local = unsafe { current_cpu_local_ptr() };
        let mono_before = hr_monotonic_timer_ticks();
        let cpu0_before = hr_cpu_preempt_ticks(0);
        unsafe {
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 1);
            dispatch_irq_hooks(0, true);
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 0);
        }
        assert_eq!(hr_monotonic_timer_ticks(), mono_before + 1);
        assert_eq!(hr_cpu_preempt_ticks(0), cpu0_before + 1);
        assert_eq!(hr_cpu_preempt_ticks(-1), 0);
        assert_eq!(hr_cpu_preempt_ticks(MAX_SMP_CPUS as i64), 0);
    }
}
