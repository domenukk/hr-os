//! AArch64 EL1 GICv2 IRQ, ARM Generic Timer, `VBAR_EL1` setup, synchronous/asynchronous
//! EL0 & EL1 fault logging + EL0->EL1 recovery, and 6-argument EL0 `SVC #0` routing.

use core::{
    arch::{asm, naked_asm},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

/// QEMU `virt` GICv2 Distributor (`0x0800_0000`) and CPU Interface (`0x0801_0000`) MMIO layout.
const GICD_BASE_ADDR: usize = 0x0800_0000;
const GICD_CTLR_ADDR: usize = GICD_BASE_ADDR;
const GICD_IGROUPR0_ADDR: usize = GICD_BASE_ADDR + 0x0080;
const GICD_ISENABLER0_ADDR: usize = GICD_BASE_ADDR + 0x0100;
const GICD_ICENABLER0_ADDR: usize = GICD_BASE_ADDR + 0x0180;
const GICD_ICPENDR0_ADDR: usize = GICD_BASE_ADDR + 0x0280;
const GICD_IPRIORITYR_BASE_ADDR: usize = GICD_BASE_ADDR + 0x0400;
const GICD_CTLR_ENABLE: u32 = 1;

const GICC_BASE_ADDR: usize = 0x0801_0000;
const GICC_CTLR_ADDR: usize = GICC_BASE_ADDR;
const GICC_PMR_ADDR: usize = GICC_BASE_ADDR + 0x0004;
const GICC_BPR_ADDR: usize = GICC_BASE_ADDR + 0x0008;
const GICC_IAR_ADDR: usize = GICC_BASE_ADDR + 0x000C;
const GICC_EOIR_ADDR: usize = GICC_BASE_ADDR + 0x0010;
const GICC_CTLR_ENABLE: u32 = 1;
const GICC_PMR_UNMASK_ALL: u32 = 0xFF;
const GIC_TIMER_PRIORITY: u32 = 0x80;
const GICC_IRQ_ID_MASK: u32 = 0x3FF;
const GICC_SPURIOUS_MIN: u32 = 1020;

const PPI_VIRT_TIMER: u32 = 27;
const PPI_PHYS_TIMER: u32 = 30;
const TIMER_HZ: u64 = 100;
const MAX_TIMER_HZ: u64 = 10_000;
const FALLBACK_CNTFRQ_HZ: u64 = 62_500_000;
const CNTV_CTL_ENABLE_UNMASKED: u64 = 1;
#[cfg(target_os = "none")]
const DAIF_IRQ_MASK_BIT: u64 = 1 << 7;

/// Saved `SPSR_EL1` encoding for returning into `EL1h` with DAIF masked (`0x3C5`).
const SPSR_EL1H_MASKED: u64 = 0x3C5;

static AARCH64_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
static AARCH64_TIMER_HZ: AtomicU64 = AtomicU64::new(TIMER_HZ);
static AARCH64_IRQ_TICK_OFFSET: AtomicU64 = AtomicU64::new(0);
static AARCH64_LAST_TICKS: AtomicU64 = AtomicU64::new(0);
static AARCH64_TIMER_ARMED: AtomicBool = AtomicBool::new(false);

/// Saved EL0/EL1 register block matching `SAVE_REGS` in `boot/src/arch/aarch64/vectors.s` (`800 B`).
#[repr(C, align(16))]
pub struct Aarch64TrapFrame {
    pub gprs: [u64; 30], // x0..x29 at [0..240)
    pub x30: u64,        // [240]
    pub tpidr_el0: u64,  // [248]
    pub elr_el1: u64,    // [256]
    pub spsr_el1: u64,   // [264]
    pub fpcr: u64,       // [272]
    pub fpsr: u64,       // [280]
    pub neon: [u8; 512], // q0..q31 at [288..800)
}

const _: () = {
    assert!(core::mem::size_of::<Aarch64TrapFrame>() == 800);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, x30) == 240);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, tpidr_el0) == 248);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, elr_el1) == 256);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, spsr_el1) == 264);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, fpcr) == 272);
    assert!(core::mem::offset_of!(Aarch64TrapFrame, neon) == 288);
};

#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".weak _vectors",
    ".weak hr_aarch64_install_vbar_only",
    ".weak hr_aarch64_set_vbar",
    ".weak aarch64_ap_entry",
    ".weak hr_pthread_try_claim_worker",
);

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static _vectors: *const u8;
    #[linkage = "weak"]
    static hr_aarch64_install_vbar_only: *const u8;
    #[linkage = "weak"]
    static hr_aarch64_set_vbar: *const u8;
    #[linkage = "weak"]
    static aarch64_ap_entry: *const u8;
    #[linkage = "weak"]
    static hr_pthread_try_claim_worker: *const u8;
}

/// Installs `VBAR_EL1 = _vectors` during early `hr_runtime_init` without unmasking IRQs.
#[cfg(target_os = "none")]
pub(crate) unsafe fn install_early_vbar_el1() {
    let helper = core::ptr::read_volatile(&raw const hr_aarch64_install_vbar_only) as usize;
    if helper != 0 {
        let func: unsafe extern "C" fn() = core::mem::transmute(helper);
        func();
    } else {
        let vec_base = core::ptr::read_volatile(&raw const _vectors) as usize as u64;
        if vec_base != 0 {
            asm!("msr vbar_el1, {}", "isb", in(reg) vec_base, options(nomem, nostack));
        }
    }
    #[cfg(not(test))]
    crate::cpu_local::log_aarch64_ttbr1_status_once();
}

/// Installs `VBAR_EL1 = _vectors` and unmasks EL1 IRQs (`DAIF.I = 0`) during `hr_idt_init`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn init_vbar_and_enable_irqs() {
    let helper = core::ptr::read_volatile(&raw const hr_aarch64_set_vbar) as usize;
    if helper != 0 {
        let func: unsafe extern "C" fn() = core::mem::transmute(helper);
        func();
    } else {
        install_early_vbar_el1();
        asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags));
    }
}

/// Returns the monotonic AArch64 timer IRQ tick counter.
#[inline]
pub fn aarch64_irq_ticks() -> u64 {
    AARCH64_IRQ_TICKS.load(Ordering::Relaxed)
}

#[inline]
unsafe fn read_cntfrq_hz() -> u64 {
    let freq: u64;
    asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
    if freq == 0 {
        FALLBACK_CNTFRQ_HZ
    } else {
        freq
    }
}

#[inline]
unsafe fn read_cntvct_scaled_ticks(hz: u64) -> u64 {
    let safe_hz = if hz == 0 { TIMER_HZ } else { hz };
    let cnt: u64;
    asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
    let freq = read_cntfrq_hz();
    let secs = cnt / freq;
    let rem = cnt % freq;
    let sub_ticks = ((u128::from(rem) * u128::from(safe_hz)) / u128::from(freq)) as u64;
    secs.saturating_mul(safe_hz).saturating_add(sub_ticks)
}

#[inline]
unsafe fn current_timer_interval() -> u64 {
    let hz = AARCH64_TIMER_HZ.load(Ordering::Relaxed);
    let safe_hz = if hz == 0 { TIMER_HZ } else { hz };
    (read_cntfrq_hz() / safe_hz).max(1)
}

#[inline]
unsafe fn rearm_phys_timer() {
    let interval = current_timer_interval();
    asm!(
        "msr cntp_tval_el0, {}",
        "isb",
        in(reg) interval,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline]
unsafe fn rearm_virt_timer() {
    let interval = current_timer_interval();
    asm!(
        "msr cntv_tval_el0, {}",
        "isb",
        in(reg) interval,
        options(nomem, nostack, preserves_flags)
    );
}

/// Enables this PE's banked GICv2 Virtual Timer PPI (`INTID 27`) and GICC CPU interface.
#[cfg(target_os = "none")]
unsafe fn configure_pe_gicv2_virt_timer() {
    // Quiesce virtual timer before programming banked GICv2 PPI lines.
    asm!(
        "msr cntv_ctl_el0, xzr",
        "isb",
        options(nomem, nostack, preserves_flags)
    );

    let ppi_bit = 1u32 << PPI_VIRT_TIMER;
    core::ptr::write_volatile(GICD_ICENABLER0_ADDR as *mut u32, ppi_bit);
    core::ptr::write_volatile(GICD_ICPENDR0_ADDR as *mut u32, ppi_bit);

    let igroup0 = core::ptr::read_volatile(GICD_IGROUPR0_ADDR as *const u32);
    core::ptr::write_volatile(GICD_IGROUPR0_ADDR as *mut u32, igroup0 & !ppi_bit);

    let prio_addr = (GICD_IPRIORITYR_BASE_ADDR + ((PPI_VIRT_TIMER as usize) & !3)) as *mut u32;
    let prio_shift = (PPI_VIRT_TIMER & 3) * 8;
    let old_prio = core::ptr::read_volatile(prio_addr.cast_const());
    let new_prio = (old_prio & !(0xFFu32 << prio_shift)) | (GIC_TIMER_PRIORITY << prio_shift);
    core::ptr::write_volatile(prio_addr, new_prio);

    core::ptr::write_volatile(GICD_ISENABLER0_ADDR as *mut u32, ppi_bit);
    let gicd_ctlr = core::ptr::read_volatile(GICD_CTLR_ADDR as *const u32);
    core::ptr::write_volatile(GICD_CTLR_ADDR as *mut u32, gicd_ctlr | GICD_CTLR_ENABLE);

    core::ptr::write_volatile(GICC_PMR_ADDR as *mut u32, GICC_PMR_UNMASK_ALL);
    core::ptr::write_volatile(GICC_BPR_ADDR as *mut u32, 0);
    let gicc_ctlr = core::ptr::read_volatile(GICC_CTLR_ADDR as *const u32);
    core::ptr::write_volatile(GICC_CTLR_ADDR as *mut u32, gicc_ctlr | GICC_CTLR_ENABLE);
    asm!("dsb sy", "isb", options(nostack, preserves_flags));
}

/// Configures the QEMU `virt` GICv2 Distributor (`0x0800_0000`) & CPU Interface (`0x0801_0000`)
/// for the ARM Generic Virtual Timer PPI (`INTID 27`) and arms periodic timer interrupts at
/// `freq_hz` (defaulting to `100 Hz` when `freq_hz <= 0`).
///
/// # Safety
/// Must be called at EL1 with GICv2 MMIO mapped at `0x0800_0000..0x0802_0000`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn init_gicv2_and_virt_timer(freq_hz: i64) {
    let hz = if freq_hz > 0 {
        (freq_hz as u64).min(MAX_TIMER_HZ)
    } else {
        TIMER_HZ
    };
    AARCH64_TIMER_HZ.store(hz, Ordering::Relaxed);

    if crate::virtio_vsock::is_avf_platform() {
        asm!(
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
        // Android AVF / crosvm uses GICv3 at 0x3FFF_0000 rather than QEMU virt's GICv2 at
        // 0x0800_0000; keep monotonic ticks backed by CNTVCT_EL0 / CNTFRQ_EL0.
        crate::cpu_local::mark_kernel_irq_hooks_ready();
        return;
    }

    configure_pe_gicv2_virt_timer();

    let base_ticks = read_cntvct_scaled_ticks(hz);
    let cur_irq = aarch64_irq_ticks();
    AARCH64_IRQ_TICK_OFFSET.store(base_ticks.saturating_sub(cur_irq), Ordering::Relaxed);

    rearm_virt_timer();
    asm!(
        "msr cntv_ctl_el0, {}",
        "isb",
        in(reg) CNTV_CTL_ENABLE_UNMASKED,
        options(nomem, nostack, preserves_flags)
    );
    AARCH64_TIMER_ARMED.store(true, Ordering::Release);
    crate::cpu_local::mark_kernel_irq_hooks_ready();
}

/// Returns a strictly monotonic 100 Hz (or configured `hr_pit_init` rate) OS tick count driven by
/// [`aarch64_irq_ticks`], with a `CNTFRQ_EL0`-scaled hardware fallback when EL1 IRQs are masked
/// or prior to GICv2 timer activation so early boot and IRQ-masked waits always advance cleanly.
///
/// # Safety
/// Must be called on AArch64 where `CNTVCT_EL0` / `CNTFRQ_EL0` (and `DAIF` at EL1) are readable.
pub(crate) unsafe fn read_monotonic_os_ticks() -> i64 {
    let hz = AARCH64_TIMER_HZ.load(Ordering::Relaxed);
    let irq_ticks = aarch64_irq_ticks();
    #[cfg(target_os = "none")]
    let raw = {
        let daif: u64;
        asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags));
        let irqs_unmasked = (daif & DAIF_IRQ_MASK_BIT) == 0;
        if AARCH64_TIMER_ARMED.load(Ordering::Acquire) && irqs_unmasked && irq_ticks > 0 {
            AARCH64_IRQ_TICK_OFFSET
                .load(Ordering::Relaxed)
                .saturating_add(irq_ticks)
        } else {
            read_cntvct_scaled_ticks(hz)
        }
    };
    #[cfg(not(target_os = "none"))]
    let raw = {
        if AARCH64_TIMER_ARMED.load(Ordering::Acquire) && irq_ticks > 0 {
            AARCH64_IRQ_TICK_OFFSET
                .load(Ordering::Relaxed)
                .saturating_add(irq_ticks)
        } else if irq_ticks > 0 {
            irq_ticks
        } else {
            read_cntvct_scaled_ticks(hz)
        }
    };
    let prev = AARCH64_LAST_TICKS.fetch_max(raw, Ordering::Relaxed);
    raw.max(prev) as i64
}

fn uart_put_bytes(bytes: &[u8]) {
    for &b in bytes {
        crate::hw_io::serial_putchar(b);
    }
}

fn uart_put_hex64(val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    uart_put_bytes(b"0x");
    for i in (0..16).rev() {
        let d = ((val >> (i * 4)) & 0xF) as usize;
        crate::hw_io::serial_putchar(HEX[d]);
    }
}

/// Handles EL1 and EL0 asynchronous IRQs vectored from `stub_el1_spx_irq` / `stub_el0_a64_irq`.
///
/// # Safety
/// Must only be invoked from an AArch64 EL1 IRQ vector stub with mapped GICv2 at `0x0801_0000`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_aarch64_irq_handler() {
    if crate::virtio_vsock::is_avf_platform() {
        return;
    }
    let iar = core::ptr::read_volatile(GICC_IAR_ADDR as *const u32);
    let irq_id = iar & GICC_IRQ_ID_MASK;
    if irq_id >= GICC_SPURIOUS_MIN {
        return;
    }
    let cpu_id = crate::cpu_local::current_cpu_id();
    let is_timer = match irq_id {
        PPI_PHYS_TIMER => {
            if cpu_id == 0 {
                AARCH64_IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
            }
            rearm_phys_timer();
            true
        }
        PPI_VIRT_TIMER => {
            if cpu_id == 0 {
                AARCH64_IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
            }
            rearm_virt_timer();
            true
        }
        _ => false,
    };
    core::ptr::write_volatile(GICC_EOIR_ADDR as *mut u32, iar);
    if cpu_id == 0 {
        crate::cpu_local::dispatch_irq_hooks(i64::from(irq_id), is_timer);
    } else if is_timer {
        crate::cpu_local::record_cpu_preempt_tick(cpu_id);
    }
}

unsafe extern "C" fn aarch64_el0_fault_exit_impl(code: i64) -> ! {
    crate::signal_aarch64::reset_el0_signal_table();
    if crate::cpu_local::is_blob_jmp_armed() {
        crate::paging::ring3_blob_exit_unwind(code, true);
    }
    let slot = crate::paging::active_proc_slot_for_current_cpu();
    crate::paging::hr_thread_return_slot(slot, code);
    crate::hw_io::halt_loop()
}

#[unsafe(naked)]
unsafe extern "C" fn aarch64_el0_fault_exit_trampoline() -> ! {
    naked_asm!(
        "msr daifset, #0xf",
        "bl {impl_fn}",
        "2: wfe",
        "b 2b",
        impl_fn = sym aarch64_el0_fault_exit_impl,
    );
}

/// Logs `ESR_EL1`, `FAR_EL1`, `ELR_EL1`, and `SPSR_EL1` for all non-SVC EL0 and EL1 exceptions.
/// For EL0 exceptions (`from_el0 != 0`), rewrites `ELR_EL1`/`SPSR_EL1` to unwind cleanly back
/// to EL1 supervisor (`1`) instead of hanging inside `wfe; b .`.
///
/// # Safety
/// Must only be invoked from `boot/src/arch/aarch64/vectors.s` with a valid saved `Aarch64TrapFrame`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_aarch64_exception_handler(
    frame_ptr: *mut Aarch64TrapFrame,
    from_el0: u64,
    vec_kind: u64,
) -> i64 {
    let (esr, far, elr, spsr): (u64, u64, u64, u64);
    asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, elr_el1", out(reg) elr, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, spsr_el1", out(reg) spsr, options(nomem, nostack, preserves_flags));
    let ec = (esr >> 26) & 0x3F;

    if from_el0 != 0
        && vec_kind == 0
        && !frame_ptr.is_null()
        && crate::signal_aarch64::try_deliver_el0_signal(&mut *frame_ptr, ec, esr, far, elr, spsr)
    {
        return 1;
    }

    uart_put_bytes(if from_el0 != 0 {
        b"\r\n[AARCH64-TRAP] EL0 fault kind="
    } else {
        b"\r\n[AARCH64-TRAP] EL1 fault kind="
    });
    uart_put_hex64(vec_kind);
    uart_put_bytes(b" EC=");
    uart_put_hex64(ec);
    uart_put_bytes(b" ESR_EL1=");
    uart_put_hex64(esr);
    uart_put_bytes(b" FAR_EL1=");
    uart_put_hex64(far);
    uart_put_bytes(b" ELR_EL1=");
    uart_put_hex64(elr);
    uart_put_bytes(b" SPSR_EL1=");
    uart_put_hex64(spsr);
    if from_el0 != 0 && (elr & 3) == 0 && elr >= 0x1000 {
        let mut insn_bytes = [0u8; 4];
        if crate::paging::hr_copy_from_user(insn_bytes.as_mut_ptr() as i64, elr as i64, 4) == 0 {
            let insn = u32::from_le_bytes(insn_bytes);
            uart_put_bytes(b" INSN=");
            uart_put_hex64(u64::from(insn));
        }
    }
    uart_put_bytes(b"\r\n");

    if from_el0 != 0 && !frame_ptr.is_null() {
        let frame = &mut *frame_ptr;
        let fault_vec = if vec_kind == 0 { ec } else { 64 + vec_kind };
        let exit_code = -(1000 + fault_vec as i64);
        frame.gprs[0] = exit_code as u64;
        frame.tpidr_el0 = 0;
        frame.spsr_el1 = SPSR_EL1H_MASKED;
        frame.elr_el1 = aarch64_el0_fault_exit_trampoline as *const () as usize as u64;
        return 1;
    }

    0
}

/// Handles EL0 AArch64 `SVC #0` system calls vectored from `stub_el0_a64_sync`, routing through
/// [`crate::cpu_local::hr_syscall_entry_dispatch`] (`ABI_HROS_MICROKERNEL` vs `ABI_POSIX_COMPAT`).
///
/// # Safety
/// Must only be invoked from `stub_el0_a64_sync` with caller register values loaded from `SAVE_REGS`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_aarch64_svc_handler(
    nr: i64,
    arg0: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> i64 {
    crate::cpu_local::hr_syscall_entry_dispatch(nr, arg0, arg1, arg2, arg3, arg4, arg5)
}

// ─── AArch64 PSCI `CPU_ON` (`0xC400_0003`) SMP Secondary PE Bringup ─────────

const PSCI_0_2_FN64_CPU_ON: u64 = 0xC400_0003;
const PSCI_RET_SUCCESS: i64 = 0;
const PSCI_RET_INVALID_PARAMETERS: i64 = -2;
const PSCI_RET_DENIED: i64 = -3;
const PSCI_RET_ALREADY_ON: i64 = -4;
const AARCH64_AP_STACK_BYTES: usize = 16_384;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Aarch64ApBootCtx {
    cpu_idx: u64,
    stack_top: u64,
}

#[repr(C, align(16))]
struct Aarch64ApStack([u8; AARCH64_AP_STACK_BYTES]);

static mut AARCH64_AP_BOOT_CTXS: [Aarch64ApBootCtx; crate::paging::MAX_SMP_CPUS] =
    [Aarch64ApBootCtx {
        cpu_idx: 0,
        stack_top: 0,
    }; crate::paging::MAX_SMP_CPUS];

static mut AARCH64_AP_STACKS: [Aarch64ApStack; crate::paging::MAX_SMP_CPUS] =
    [const { Aarch64ApStack([0; AARCH64_AP_STACK_BYTES]) }; crate::paging::MAX_SMP_CPUS];

const _: () = {
    assert!(core::mem::offset_of!(Aarch64ApBootCtx, cpu_idx) == 0);
    assert!(core::mem::offset_of!(Aarch64ApBootCtx, stack_top) == 8);
};

#[cfg(all(target_os = "none", not(test)))]
#[inline]
unsafe fn clean_dcache_poc(addr: u64) {
    asm!(
        "dc cvac, {}",
        "dsb sy",
        in(reg) addr,
        options(nostack, preserves_flags)
    );
}

#[cfg(all(target_os = "none", not(test)))]
#[inline]
unsafe fn psci_cpu_on(target_mpidr: u64, entry_pa: u64, context_id: u64) -> i64 {
    let ret: i64;
    // SMCCC 1.0/1.1 permits the hypervisor (e.g. Android pKVM) to overwrite x0..x3 (and x4..x17
    // on SMCCC 1.0); mark x1..x3 as inout discarded outputs plus clobber_abi("C") so LLVM
    // never hoists loop counters or entry_pa across `hvc #0`.
    asm!(
        "hvc #0",
        inout("x0") PSCI_0_2_FN64_CPU_ON => ret,
        inout("x1") target_mpidr => _,
        inout("x2") entry_pa => _,
        inout("x3") context_id => _,
        clobber_abi("C"),
        options(nostack)
    );
    ret
}

/// Secondary PE Rust entry point branched to by `aarch64_ap_entry` after MMU + `VBAR_EL1` init.
///
/// # Safety
/// Must be called solely by `aarch64_ap_entry` at EL1h on a dedicated 16-byte-aligned stack.
#[no_mangle]
pub unsafe extern "C" fn hr_aarch64_ap_rust_entry(_cpu_idx: u64) -> ! {
    #[cfg(all(target_os = "none", not(test)))]
    {
        let idx = _cpu_idx as usize;
        if idx == 0 || idx >= crate::paging::MAX_SMP_CPUS {
            crate::hw_io::halt_loop();
        }
        let legacy_va = crate::hw_io::translate_addr(
            (libhr_common::kernel_layout::MEM_CPU_LOCAL_TABLE
                + idx * libhr_common::kernel_layout::CPU_LOCAL_ENTRY_SIZE) as i64,
        ) as u64;
        crate::cpu_local::bind_aarch64_cpu_local(idx, legacy_va);

        if !crate::virtio_vsock::is_avf_platform() {
            configure_pe_gicv2_virt_timer();
            rearm_virt_timer();
            asm!(
                "msr cntv_ctl_el0, {}",
                "isb",
                in(reg) CNTV_CTL_ENABLE_UNMASKED,
                options(nomem, nostack, preserves_flags)
            );
            asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags));
        }

        let entry_u32 = legacy_va as usize as *mut u32;
        core::ptr::write_volatile(entry_u32, idx as u32);
        core::ptr::write_volatile(entry_u32.add(1), idx as u32);
        core::ptr::write_volatile(entry_u32.add(2), 1); // +8 active
        crate::cpu_local::ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
        core::sync::atomic::fence(Ordering::SeqCst);
        core::ptr::write_volatile(entry_u32.add(3), 1); // +12 active

        loop {
            let claim_sym =
                core::ptr::read_volatile(&raw const hr_pthread_try_claim_worker) as usize;
            let claimed = if claim_sym != 0 {
                let claim_fn: unsafe extern "C" fn(usize) -> i32 = core::mem::transmute(claim_sym);
                claim_fn(idx) > 0
            } else {
                false
            };
            if claimed {
                asm!("yield", options(nomem, nostack, preserves_flags));
            } else {
                asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }
    #[cfg(not(all(target_os = "none", not(test))))]
    {
        crate::hw_io::halt_loop()
    }
}

/// Probes secondary PEs `1..MAX_SMP_CPUS` via PSCI `CPU_ON` (`0xC400_0003`), stopping cleanly on
/// `PSCI_RET_INVALID_PARAMETERS (-2)` or `PSCI_RET_DENIED (-3)`. Returns online CPU count (`>= 1`).
pub(crate) unsafe fn aarch64_smp_boot_aps() -> i64 {
    #[cfg(all(target_os = "none", not(test)))]
    {
        let bsp_entry =
            crate::hw_io::translate_addr(libhr_common::kernel_layout::MEM_CPU_LOCAL_TABLE as i64)
                as *mut u32;
        core::ptr::write_volatile(bsp_entry, 0);
        core::ptr::write_volatile(bsp_entry.add(1), 0);
        core::ptr::write_volatile(bsp_entry.add(2), 1);
        core::ptr::write_volatile(bsp_entry.add(3), 1);
        crate::cpu_local::bind_aarch64_cpu_local(0, bsp_entry as usize as u64);

        let count_ptr =
            crate::hw_io::translate_addr(libhr_common::kernel_layout::MEM_CPU_COUNT as i64)
                as *mut u32;
        core::ptr::write_volatile(count_ptr, 1);
        crate::cpu_local::ONLINE_CPU_COUNT.store(1, Ordering::Release);

        let entry_pa = core::ptr::read_volatile(&raw const aarch64_ap_entry) as usize as u64;
        if entry_pa == 0 {
            return 1;
        }

        let mut discovered: usize = 1;
        for cpu_idx in 1..crate::paging::MAX_SMP_CPUS {
            let ap_tbl = crate::hw_io::translate_addr(
                (libhr_common::kernel_layout::MEM_CPU_LOCAL_TABLE
                    + cpu_idx * libhr_common::kernel_layout::CPU_LOCAL_ENTRY_SIZE)
                    as i64,
            ) as *mut u32;
            core::ptr::write_volatile(ap_tbl, cpu_idx as u32);
            core::ptr::write_volatile(ap_tbl.add(1), cpu_idx as u32);
            core::ptr::write_volatile(ap_tbl.add(2), 0);
            core::ptr::write_volatile(ap_tbl.add(3), 0);

            let stack_top = ((&raw const AARCH64_AP_STACKS[cpu_idx].0) as *const u8 as u64
                + AARCH64_AP_STACK_BYTES as u64)
                & !0xF;
            let ctx_ptr = (&raw mut AARCH64_AP_BOOT_CTXS[cpu_idx]).cast::<Aarch64ApBootCtx>();
            core::ptr::write_volatile(
                ctx_ptr,
                Aarch64ApBootCtx {
                    cpu_idx: cpu_idx as u64,
                    stack_top,
                },
            );
            clean_dcache_poc(ctx_ptr as usize as u64);

            let ret = psci_cpu_on(cpu_idx as u64, entry_pa, ctx_ptr as usize as u64);
            if ret == PSCI_RET_INVALID_PARAMETERS || ret == PSCI_RET_DENIED {
                break;
            }
            if ret == PSCI_RET_ALREADY_ON {
                discovered += 1;
                continue;
            }
            if ret != PSCI_RET_SUCCESS {
                break;
            }

            let mut spins = 20_000_000u32;
            while spins > 0 && core::ptr::read_volatile(ap_tbl.add(3)) == 0 {
                asm!("yield", options(nomem, nostack, preserves_flags));
                spins -= 1;
            }
            if core::ptr::read_volatile(ap_tbl.add(3)) != 0 {
                discovered += 1;
            }
        }

        core::ptr::write_volatile(count_ptr, discovered as u32);
        discovered as i64
    }
    #[cfg(not(all(target_os = "none", not(test))))]
    {
        1
    }
}
