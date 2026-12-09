//! Time-related stubs.
//! Uses hardware MC146818 CMOS RTC (on bare-metal `x86_64`), QEMU `virt` PL031 RTC
//! (`0x0901_0000` on bare-metal `aarch64`), or kernel `SYS_CLOCK_GETTIME`/`SYS_TIME`
//! under `feature = "servo_user"`, anchored against `rdtsc` / `cntvct_el0`.

// Approximate TSC frequency (2 GHz) on x86_64.
#[cfg(not(target_arch = "aarch64"))]
const TSC_FREQ_HZ: u64 = 2_000_000_000;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const USEC_PER_SEC: u64 = 1_000_000;
const SECS_PER_MIN: i64 = 60;
const SECS_PER_HOUR: i64 = 3_600;
const SECS_PER_DAY: i64 = 86_400;
#[cfg(target_arch = "aarch64")]
const DEFAULT_AARCH64_CNTFRQ_HZ: u64 = 62_500_000;

/// Read the hardware timer counter.
#[inline(always)]
fn rdtsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let cnt: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
        cnt
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    0
}

/// Timespec structure matching Linux's layout.
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// Timeval structure.
#[repr(C)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

// Clock IDs
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;

/// Fallback Unix epoch base (2026-09-30T14:53:20Z) used when no calibrated hardware RTC is present.
const REALTIME_EPOCH_BASE: u64 = 1_790_780_000;

/// Minimum plausible calibrated wall-clock Unix epoch (`2023-11-14T22:13:20Z`) for PL031 / syscall RTC.
#[cfg(any(
    test,
    all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user")
    ),
    all(not(test), feature = "servo_user")
))]
const MIN_PLAUSIBLE_RTC_EPOCH: u64 = 1_700_000_000;

/// Validates a 32-bit QEMU `virt` PL031 `RTCDR` epoch reading against `MIN_PLAUSIBLE_RTC_EPOCH`.
#[cfg(any(
    test,
    all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
#[inline]
pub(crate) const fn validate_pl031_rtcdr(raw_secs: u32) -> Option<u64> {
    let secs = raw_secs as u64;
    if secs >= MIN_PLAUSIBLE_RTC_EPOCH {
        Some(secs)
    } else {
        None
    }
}

/// Minimum plausible calibrated CMOS RTC timestamp: 2024-01-01T00:00:00Z.
#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
const MIN_CALIBRATED_RTC_EPOCH: u64 = 1_704_067_200;

#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
const CMOS_STATUS_B_24H: u8 = 0x02;
#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
const CMOS_STATUS_B_BINARY: u8 = 0x04;
#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
const CMOS_HOUR_PM_BIT: u8 = 0x80;

#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct RawCmosRtc {
    sec: u8,
    min: u8,
    hour: u8,
    day: u8,
    mon: u8,
    year: u8,
    century: u8,
    status_b: u8,
}

#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
#[inline]
const fn decode_rtc_byte(val: u8, is_binary: bool) -> u8 {
    if is_binary {
        val
    } else {
        ((val >> 4) * 10).wrapping_add(val & 0x0F)
    }
}

#[cfg(any(
    test,
    all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    )
))]
fn decode_cmos_rtc_to_unix(raw: RawCmosRtc) -> Option<u64> {
    let is_binary = (raw.status_b & CMOS_STATUS_B_BINARY) != 0;
    let is_24h = (raw.status_b & CMOS_STATUS_B_24H) != 0;

    let sec = decode_rtc_byte(raw.sec, is_binary);
    let min = decode_rtc_byte(raw.min, is_binary);
    let hour = if is_24h {
        decode_rtc_byte(raw.hour, is_binary)
    } else {
        let pm = (raw.hour & CMOS_HOUR_PM_BIT) != 0;
        let h12 = decode_rtc_byte(raw.hour & !CMOS_HOUR_PM_BIT, is_binary);
        if !(1..=12).contains(&h12) {
            return None;
        }
        match (pm, h12) {
            (false, 12) => 0,
            (false, h) => h,
            (true, 12) => 12,
            (true, h) => h + 12,
        }
    };
    let day = decode_rtc_byte(raw.day, is_binary);
    let mon = decode_rtc_byte(raw.mon, is_binary);
    let year_2d = i64::from(decode_rtc_byte(raw.year, is_binary));
    let century = i64::from(decode_rtc_byte(raw.century, is_binary));

    if sec > 59 || min > 59 || hour > 23 || !(1..=12).contains(&mon) || year_2d > 99 {
        return None;
    }
    let full_year = if (19..=29).contains(&century) {
        century * 100 + year_2d
    } else {
        2000 + year_2d
    };
    let mdays = strftime::month_lengths_for_year(full_year);
    if day == 0 || i64::from(day) > mdays[(mon - 1) as usize] {
        return None;
    }

    if full_year < 1970 {
        return None;
    }
    let days = strftime::days_from_civil(i128::from(full_year), u32::from(mon), i128::from(day));
    if days < 0 || days > i128::from(u64::MAX) {
        return None;
    }

    let epoch = (days as u64)
        .checked_mul(SECS_PER_DAY as u64)?
        .checked_add(u64::from(hour) * (SECS_PER_HOUR as u64))?
        .checked_add(u64::from(min) * (SECS_PER_MIN as u64))?
        .checked_add(u64::from(sec))?;
    if epoch >= MIN_CALIBRATED_RTC_EPOCH {
        Some(epoch)
    } else {
        None
    }
}

#[cfg(all(
    not(test),
    target_arch = "x86_64",
    target_os = "none",
    not(feature = "servo_user")
))]
mod cmos_rtc_x86 {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use super::*;

    const CMOS_ADDR_PORT: u16 = 0x70;
    const CMOS_DATA_PORT: u16 = 0x71;
    const CMOS_NMI_DISABLE_BIT: u8 = 0x80;
    const CMOS_REG_SEC: u8 = 0x00;
    const CMOS_REG_MIN: u8 = 0x02;
    const CMOS_REG_HOUR: u8 = 0x04;
    const CMOS_REG_DAY: u8 = 0x07;
    const CMOS_REG_MON: u8 = 0x08;
    const CMOS_REG_YEAR: u8 = 0x09;
    const CMOS_REG_STATUS_A: u8 = 0x0A;
    const CMOS_REG_STATUS_B: u8 = 0x0B;
    const CMOS_REG_STATUS_D: u8 = 0x0D;
    const CMOS_REG_CENTURY: u8 = 0x32;
    const CMOS_STATUS_A_UIP: u8 = 0x80;
    const CMOS_UIP_MAX_SPINS: u32 = 100_000;
    const CMOS_MAX_READ_ATTEMPTS: usize = 4;
    const RFLAGS_IF_BIT: u64 = 1 << 9;

    static CMOS_PORT_LOCK: AtomicBool = AtomicBool::new(false);
    static RTC_ANCHOR_TSC: AtomicU64 = AtomicU64::new(0);
    static RTC_ANCHOR_EPOCH: AtomicU64 = AtomicU64::new(0);

    /// Serializes MC146818 `0x70`/`0x71` index+data pairs with local IRQs and NMI masked.
    struct CmosIrqLockGuard {
        saved_rflags: u64,
    }

    impl CmosIrqLockGuard {
        #[inline]
        unsafe fn acquire() -> Self {
            loop {
                let flags: u64;
                core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
                if !CMOS_PORT_LOCK.swap(true, Ordering::Acquire) {
                    return Self {
                        saved_rflags: flags,
                    };
                }
                if (flags & RFLAGS_IF_BIT) != 0 {
                    core::arch::asm!("sti", options(nomem, nostack));
                }
                core::hint::spin_loop();
            }
        }
    }

    impl Drop for CmosIrqLockGuard {
        #[inline]
        fn drop(&mut self) {
            unsafe {
                // Re-enable NMI on a safe read-only status register before dropping the lock.
                core::arch::asm!(
                    "out dx, al",
                    in("dx") CMOS_ADDR_PORT,
                    in("al") CMOS_REG_STATUS_D,
                    options(nomem, nostack, preserves_flags),
                );
                let _discard: u8;
                core::arch::asm!(
                    "in al, dx",
                    in("dx") CMOS_DATA_PORT,
                    out("al") _discard,
                    options(nomem, nostack, preserves_flags),
                );
                CMOS_PORT_LOCK.store(false, Ordering::Release);
                if (self.saved_rflags & RFLAGS_IF_BIT) != 0 {
                    core::arch::asm!("sti", options(nomem, nostack));
                }
            }
        }
    }

    #[inline]
    unsafe fn cmos_read_reg_locked(reg: u8) -> u8 {
        let val: u8;
        core::arch::asm!(
            "out dx, al",
            in("dx") CMOS_ADDR_PORT,
            in("al") CMOS_NMI_DISABLE_BIT | (reg & 0x7F),
            options(nomem, nostack, preserves_flags),
        );
        core::arch::asm!(
            "in al, dx",
            in("dx") CMOS_DATA_PORT,
            out("al") val,
            options(nomem, nostack, preserves_flags),
        );
        val
    }

    unsafe fn wait_cmos_uip_clear_locked() -> bool {
        for _ in 0..CMOS_UIP_MAX_SPINS {
            if (cmos_read_reg_locked(CMOS_REG_STATUS_A) & CMOS_STATUS_A_UIP) == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    unsafe fn snapshot_cmos_once() -> Option<RawCmosRtc> {
        let _guard = CmosIrqLockGuard::acquire();
        if !wait_cmos_uip_clear_locked() {
            return None;
        }
        Some(RawCmosRtc {
            sec: cmos_read_reg_locked(CMOS_REG_SEC),
            min: cmos_read_reg_locked(CMOS_REG_MIN),
            hour: cmos_read_reg_locked(CMOS_REG_HOUR),
            day: cmos_read_reg_locked(CMOS_REG_DAY),
            mon: cmos_read_reg_locked(CMOS_REG_MON),
            year: cmos_read_reg_locked(CMOS_REG_YEAR),
            century: cmos_read_reg_locked(CMOS_REG_CENTURY),
            status_b: cmos_read_reg_locked(CMOS_REG_STATUS_B),
        })
    }

    unsafe fn read_stable_cmos_epoch() -> Option<u64> {
        let mut prev = snapshot_cmos_once()?;
        for _ in 0..CMOS_MAX_READ_ATTEMPTS {
            let cur = snapshot_cmos_once()?;
            if cur == prev {
                return decode_cmos_rtc_to_unix(cur);
            }
            prev = cur;
        }
        None
    }

    /// Returns `(boot_epoch_secs, boot_anchor_tsc)`, calibrating once from MC146818 CMOS RTC
    /// in Ring 0 and falling back to `(REALTIME_EPOCH_BASE, 0)` in Ring 3 or if pre-2024.
    pub(super) fn anchored_epoch_and_tsc() -> (u64, u64) {
        let cached = RTC_ANCHOR_EPOCH.load(Ordering::Acquire);
        if cached != 0 {
            return (cached, RTC_ANCHOR_TSC.load(Ordering::Acquire));
        }
        let can_probe_ioports = !crate::process::is_ring3_context_active();
        let (epoch, anchor_tsc) = if can_probe_ioports {
            match unsafe { read_stable_cmos_epoch() } {
                Some(rtc_epoch) => (rtc_epoch, rdtsc()),
                None => (REALTIME_EPOCH_BASE, 0),
            }
        } else {
            (REALTIME_EPOCH_BASE, 0)
        };
        match RTC_ANCHOR_EPOCH.compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_prev) => {
                RTC_ANCHOR_TSC.store(anchor_tsc, Ordering::Release);
                (epoch, anchor_tsc)
            }
            Err(existing) => (existing, RTC_ANCHOR_TSC.load(Ordering::Acquire)),
        }
    }
}

#[cfg(all(
    not(test),
    target_arch = "aarch64",
    target_os = "none",
    not(feature = "servo_user")
))]
mod pl031_rtc_aarch64 {
    use core::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// QEMU `virt` ARM PrimeCell PL031 RTC `RTCDR` data register (`0x0901_0000`).
    const PL031_RTCDR_ADDR: usize = 0x0901_0000;

    static RTC_ANCHOR_TICKS: AtomicU64 = AtomicU64::new(0);
    static RTC_ANCHOR_EPOCH: AtomicU64 = AtomicU64::new(0);

    #[inline]
    unsafe fn is_el1_supervisor() -> bool {
        let cur_el: u64;
        core::arch::asm!(
            "mrs {}, CurrentEL",
            out(reg) cur_el,
            options(nomem, nostack, preserves_flags),
        );
        ((cur_el >> 2) & 0x3) == 1
    }

    /// Calibrates wall-clock Unix epoch once from PL031 `RTCDR` when running at EL1,
    /// falling back to `(REALTIME_EPOCH_BASE, 0)` if uncalibrated or in EL0.
    pub(super) fn anchored_epoch_and_ticks() -> (u64, u64) {
        let cached = RTC_ANCHOR_EPOCH.load(Ordering::Acquire);
        if cached != 0 {
            return (cached, RTC_ANCHOR_TICKS.load(Ordering::Acquire));
        }
        let can_probe_mmio =
            !crate::process::is_ring3_context_active() && unsafe { is_el1_supervisor() };
        let (epoch, anchor_ticks) = if can_probe_mmio {
            let raw = unsafe { core::ptr::read_volatile(PL031_RTCDR_ADDR as *const u32) };
            match validate_pl031_rtcdr(raw) {
                Some(rtc_epoch) => (rtc_epoch, rdtsc()),
                None => (REALTIME_EPOCH_BASE, 0),
            }
        } else {
            (REALTIME_EPOCH_BASE, 0)
        };
        match RTC_ANCHOR_EPOCH.compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_prev) => {
                RTC_ANCHOR_TICKS.store(anchor_ticks, Ordering::Release);
                (epoch, anchor_ticks)
            }
            Err(existing) => (existing, RTC_ANCHOR_TICKS.load(Ordering::Acquire)),
        }
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
mod servo_user_wall_clock {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    const SYS_CLOCK_GETTIME: isize = 228;
    #[cfg(target_arch = "x86_64")]
    const SYS_TIME: isize = 201;
    #[cfg(target_arch = "aarch64")]
    const SYS_CLOCK_GETTIME: isize = 113;

    pub(super) fn query_kernel_realtime() -> Option<(u64, u64, u64)> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let rc: isize;
            core::arch::asm!(
                "syscall",
                inlateout("rax") SYS_CLOCK_GETTIME => rc,
                in("rdi") CLOCK_REALTIME as usize,
                in("rsi") (&raw mut ts),
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack),
            );
            if rc == 0
                && ts.tv_sec >= MIN_PLAUSIBLE_RTC_EPOCH as i64
                && (0..NSEC_PER_SEC as i64).contains(&ts.tv_nsec)
            {
                return Some((ts.tv_sec as u64, ts.tv_nsec as u64, NSEC_PER_SEC));
            }
            let secs_rc: isize;
            core::arch::asm!(
                "syscall",
                inlateout("rax") SYS_TIME => secs_rc,
                in("rdi") 0usize,
                lateout("rcx") _,
                lateout("r11") _,
                options(nomem, nostack),
            );
            if secs_rc >= MIN_PLAUSIBLE_RTC_EPOCH as isize {
                return Some((secs_rc as u64, 0, NSEC_PER_SEC));
            }
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let rc: isize;
            core::arch::asm!(
                "svc #0",
                in("x8") SYS_CLOCK_GETTIME,
                inlateout("x0") (CLOCK_REALTIME as isize) => rc,
                in("x1") (&raw mut ts),
                options(nostack),
            );
            if rc == 0
                && ts.tv_sec >= MIN_PLAUSIBLE_RTC_EPOCH as i64
                && (0..NSEC_PER_SEC as i64).contains(&ts.tv_nsec)
            {
                return Some((ts.tv_sec as u64, ts.tv_nsec as u64, NSEC_PER_SEC));
            }
        }
        None
    }
}

/// Returns the hardware counter frequency in Hz (`cntfrq_el0` on AArch64, ~2 GHz TSC on x86_64).
#[inline(always)]
fn counter_freq_hz() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let freq: u64;
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        if freq != 0 {
            freq
        } else {
            DEFAULT_AARCH64_CNTFRQ_HZ
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        TSC_FREQ_HZ
    }
}

/// Returns `(unix_seconds, remainder_ticks, counter_freq_hz)` for wall-clock queries.
#[inline]
fn sample_realtime_clock() -> (u64, u64, u64) {
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Some(wall) = servo_user_wall_clock::query_kernel_realtime() {
        return wall;
    }
    let freq = counter_freq_hz();
    let now_ticks = rdtsc();
    #[cfg(all(
        not(test),
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user")
    ))]
    let (base_epoch, base_ticks) = cmos_rtc_x86::anchored_epoch_and_tsc();
    #[cfg(all(
        not(test),
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user")
    ))]
    let (base_epoch, base_ticks) = pl031_rtc_aarch64::anchored_epoch_and_ticks();
    #[cfg(not(all(
        not(test),
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user")
    )))]
    let (base_epoch, base_ticks) = (REALTIME_EPOCH_BASE, 0u64);

    let elapsed = now_ticks.saturating_sub(base_ticks);
    let secs = base_epoch.wrapping_add(elapsed / freq);
    let rem = elapsed % freq;
    (secs, rem, freq)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32 {
    if tp.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    match clock_id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => {
            let (secs, remainder, freq) = sample_realtime_clock();
            let nsecs = ((remainder as u128) * (NSEC_PER_SEC as u128) / (freq as u128)) as u64;
            (*tp).tv_sec = secs as i64;
            (*tp).tv_nsec = nsecs as i64;
            0
        }
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
            let freq = counter_freq_hz();
            let tsc = rdtsc();
            let secs = tsc / freq;
            let remainder = tsc % freq;
            let nsecs = ((remainder as u128) * (NSEC_PER_SEC as u128) / (freq as u128)) as u64;
            (*tp).tv_sec = secs as i64;
            (*tp).tv_nsec = nsecs as i64;
            0
        }
        _ => crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL),
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn clock_getres(clock_id: i32, res: *mut Timespec) -> i32 {
    if !res.is_null() {
        (*res).tv_sec = 0;
        (*res).tv_nsec = 1; // 1 nanosecond resolution
    }
    match clock_id {
        CLOCK_REALTIME
        | CLOCK_REALTIME_COARSE
        | CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME => 0,
        _ => crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL),
    }
}

const TIMER_ABSTIME: i32 = 1;
/// Maximum bounded delay per single cooperative sleep call (`60 s`) against overflow/stall.
const MAX_SINGLE_SLEEP_NS: u128 = 60 * (NSEC_PER_SEC as u128);

unsafe fn sleep_duration_nanos(duration_ns: u128) {
    if duration_ns == 0 {
        crate::pthread::sleep_yield();
        return;
    }
    let capped_ns = duration_ns.min(MAX_SINGLE_SLEEP_NS);
    let freq = counter_freq_hz() as u128;
    let target_ticks_u128 = capped_ns.saturating_mul(freq) / (NSEC_PER_SEC as u128);
    let target_ticks = target_ticks_u128.min(u64::MAX as u128) as u64;
    if target_ticks == 0 {
        crate::cpu_relax();
        return;
    }
    let start = rdtsc();
    loop {
        crate::pthread::sleep_yield();
        crate::cpu_relax();
        if rdtsc().saturating_sub(start) >= target_ticks {
            break;
        }
    }
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn clock_nanosleep(
    clock_id: i32,
    flags: i32,
    request: *const Timespec,
    remain: *mut Timespec,
) -> i32 {
    let ts_sz = core::mem::size_of::<Timespec>() as u64;
    if request.is_null() || !crate::process::access_ok_read(request as u64, ts_sz) {
        return crate::errno_impl::EFAULT;
    }
    if !remain.is_null() && !crate::process::access_ok_write(remain as u64, ts_sz) {
        return crate::errno_impl::EFAULT;
    }
    if !matches!(
        clock_id,
        CLOCK_REALTIME
            | CLOCK_REALTIME_COARSE
            | CLOCK_MONOTONIC
            | CLOCK_MONOTONIC_RAW
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
    ) {
        return crate::errno_impl::EINVAL;
    }
    let req = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::read_unaligned(request)
    };
    if req.tv_sec < 0 || !(0..NSEC_PER_SEC as i64).contains(&req.tv_nsec) {
        return crate::errno_impl::EINVAL;
    }
    let req_ns = (req.tv_sec as u128)
        .saturating_mul(NSEC_PER_SEC as u128)
        .saturating_add(req.tv_nsec as u128);
    let wait_ns = if (flags & TIMER_ABSTIME) != 0 {
        let mut now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if clock_gettime(clock_id, &mut now) != 0 {
            return crate::errno_impl::EINVAL;
        }
        let now_ns = (now.tv_sec.max(0) as u128)
            .saturating_mul(NSEC_PER_SEC as u128)
            .saturating_add(now.tv_nsec.clamp(0, (NSEC_PER_SEC as i64) - 1) as u128);
        req_ns.saturating_sub(now_ns)
    } else {
        req_ns
    };
    sleep_duration_nanos(wait_ns);
    if !remain.is_null() && (flags & TIMER_ABSTIME) == 0 {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        (*remain).tv_sec = 0;
        (*remain).tv_nsec = 0;
    }
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gettimeofday(tv: *mut Timeval, _tz: *mut u8) -> i32 {
    if tv.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let (secs, remainder, freq) = sample_realtime_clock();
    let usecs = ((remainder as u128) * (USEC_PER_SEC as u128) / (freq as u128)) as u64;
    (*tv).tv_sec = secs as i64;
    (*tv).tv_usec = usecs as i64;
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn time(tloc: *mut i64) -> i64 {
    let (secs_u64, _, _) = sample_realtime_clock();
    let secs = secs_u64 as i64;
    if !tloc.is_null() {
        *tloc = secs;
    }
    secs
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32 {
    let rc = clock_nanosleep(CLOCK_MONOTONIC, 0, req, rem);
    if rc == 0 {
        0
    } else {
        crate::errno_impl::set_errno_ret(rc)
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn usleep(usec: u32) -> i32 {
    sleep_duration_nanos((usec as u128) * 1_000);
    0
}

mod strftime;
pub use strftime::{gmtime_r, localtime_r, mktime, strftime, Tm};
