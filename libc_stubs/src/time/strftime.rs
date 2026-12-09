//! Civil calendar conversion (`gmtime_r`, `localtime_r`, `mktime`) and `strftime` formatting.

use super::{SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MIN};

// ==========================================================================
// Time conversion stubs (O(1) Howard Hinnant proleptic Gregorian algorithms)
// ==========================================================================

const CIVIL_EPOCH_SHIFT_DAYS: i128 = 719_468;
const DAYS_PER_400Y_ERA: i128 = 146_097;

/// Converts days since `1970-01-01` (`z`) to `(year, month_1_12, mday_1_31, yday_0_365)` in O(1).
#[inline]
const fn civil_from_days(z: i128) -> (i128, u32, u32, u32) {
    let shifted = z + CIVIL_EPOCH_SHIFT_DAYS;
    let era = shifted.div_euclid(DAYS_PER_400Y_ERA);
    let doe = shifted.rem_euclid(DAYS_PER_400Y_ERA) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i128) + era * 400;
    let doy_mar = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy_mar + 2) / 153;
    let mday = (doy_mar - (153 * mp + 2) / 5 + 1) as u32;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if mon <= 2 {
        year += 1;
    }
    let yday = if mon <= 2 {
        (doy_mar - 306) as u32
    } else if is_leap_year_i128(year) {
        (doy_mar as u32) + 60
    } else {
        (doy_mar as u32) + 59
    };
    (year, mon, mday, yday)
}

/// Converts `(year, month_1_12, mday)` to days since `1970-01-01` in O(1).
#[inline]
pub(super) const fn days_from_civil(year: i128, month_1_12: u32, mday: i128) -> i128 {
    let y_adj = if month_1_12 <= 2 { year - 1 } else { year };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400) as u64;
    let mp = if month_1_12 > 2 {
        (month_1_12 - 3) as u64
    } else {
        (month_1_12 + 9) as u64
    };
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * DAYS_PER_400Y_ERA + (doe as i128) - CIVIL_EPOCH_SHIFT_DAYS + (mday - 1)
}

#[inline]
const fn is_leap_year_i128(y: i128) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Minimal struct tm.
#[repr(C)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
    pub tm_gmtoff: i64,
    pub tm_zone: *const u8,
}

static UTC_ZONE: &[u8] = b"UTC\0";

/// O(1) civil-from-days `gmtime_r` setting `errno = EOVERFLOW` if `tm_year` exceeds `i32`.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gmtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm {
    if timep.is_null() || result.is_null() {
        return core::ptr::null_mut();
    }
    let t = *timep as i128;
    let days = t.div_euclid(SECS_PER_DAY as i128);
    let rem = t.rem_euclid(SECS_PER_DAY as i128) as i64;
    let (year, mon_1_12, mday, yday) = civil_from_days(days);
    let Ok(tm_year) = i32::try_from(year - 1900) else {
        *crate::__errno_location() = crate::errno_impl::EOVERFLOW;
        return core::ptr::null_mut();
    };

    (*result).tm_sec = (rem % SECS_PER_MIN) as i32;
    (*result).tm_min = ((rem / SECS_PER_MIN) % SECS_PER_MIN) as i32;
    (*result).tm_hour = (rem / SECS_PER_HOUR) as i32;
    (*result).tm_mday = mday as i32;
    (*result).tm_mon = (mon_1_12 - 1) as i32;
    (*result).tm_year = tm_year;
    (*result).tm_wday = (days + 4).rem_euclid(7) as i32;
    (*result).tm_yday = yday as i32;
    (*result).tm_isdst = 0;
    (*result).tm_gmtoff = 0;
    (*result).tm_zone = UTC_ZONE.as_ptr();
    result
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
pub(super) const fn month_lengths_for_year(y: i64) -> [i64; 12] {
    [
        31,
        if is_leap_year_i128(y as i128) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm {
    gmtime_r(timep, result)
}

/// O(1) days-from-civil `mktime` with overflow checking and POSIX field normalization.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mktime(tm: *mut Tm) -> i64 {
    if tm.is_null() {
        *crate::__errno_location() = crate::errno_impl::EINVAL;
        return -1;
    }
    let raw_year = ((*tm).tm_year as i128) + 1900;
    let raw_mon = (*tm).tm_mon as i128;
    let norm_year = raw_year + raw_mon.div_euclid(12);
    let norm_mon_1_12 = (raw_mon.rem_euclid(12) as u32) + 1;
    let days = days_from_civil(norm_year, norm_mon_1_12, (*tm).tm_mday as i128);
    let total_secs = days
        .saturating_mul(SECS_PER_DAY as i128)
        .saturating_add(((*tm).tm_hour as i128) * (SECS_PER_HOUR as i128))
        .saturating_add(((*tm).tm_min as i128) * (SECS_PER_MIN as i128))
        .saturating_add((*tm).tm_sec as i128);
    let Ok(epoch) = i64::try_from(total_secs) else {
        *crate::__errno_location() = crate::errno_impl::EOVERFLOW;
        return -1;
    };
    if gmtime_r(&epoch, tm).is_null() {
        return -1;
    }
    epoch
}

fn push_dec2(out: &mut [u8], pos: &mut usize, val: i32) -> bool {
    if *pos + 2 > out.len() {
        return false;
    }
    let v = val.rem_euclid(100) as u8;
    out[*pos] = b'0' + (v / 10);
    out[*pos + 1] = b'0' + (v % 10);
    *pos += 2;
    true
}

fn push_dec4(out: &mut [u8], pos: &mut usize, val: i32) -> bool {
    if *pos + 4 > out.len() {
        return false;
    }
    let v = val.rem_euclid(10000) as u32;
    out[*pos] = b'0' + ((v / 1000) % 10) as u8;
    out[*pos + 1] = b'0' + ((v / 100) % 10) as u8;
    out[*pos + 2] = b'0' + ((v / 10) % 10) as u8;
    out[*pos + 3] = b'0' + (v % 10) as u8;
    *pos += 4;
    true
}

fn push_bytes(out: &mut [u8], pos: &mut usize, bytes: &[u8]) -> bool {
    if *pos + bytes.len() > out.len() {
        return false;
    }
    out[*pos..*pos + bytes.len()].copy_from_slice(bytes);
    *pos += bytes.len();
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strftime(
    s: *mut u8,
    max: usize,
    format: *const u8,
    tm: *const Tm,
) -> usize {
    if s.is_null() || format.is_null() || tm.is_null() || max == 0 {
        return 0;
    }
    const WDAYS: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let out = core::slice::from_raw_parts_mut(s, max - 1);
    let mut pos = 0usize;
    let mut fi = 0usize;
    let t = &*tm;
    while *format.add(fi) != 0 {
        let ch = *format.add(fi);
        fi += 1;
        if ch != b'%' {
            if !push_bytes(out, &mut pos, &[ch]) {
                return 0;
            }
            continue;
        }
        let spec = *format.add(fi);
        if spec == 0 {
            break;
        }
        fi += 1;
        let ok = match spec {
            b'%' => push_bytes(out, &mut pos, b"%"),
            b'Y' => push_dec4(out, &mut pos, t.tm_year + 1900),
            b'y' => push_dec2(out, &mut pos, (t.tm_year + 1900) % 100),
            b'm' => push_dec2(out, &mut pos, t.tm_mon + 1),
            b'd' => push_dec2(out, &mut pos, t.tm_mday),
            b'H' => push_dec2(out, &mut pos, t.tm_hour),
            b'I' => {
                let h12 = t.tm_hour.rem_euclid(12);
                push_dec2(out, &mut pos, if h12 == 0 { 12 } else { h12 })
            }
            b'p' => push_bytes(out, &mut pos, if t.tm_hour >= 12 { b"PM" } else { b"AM" }),
            b'e' => {
                if (0..10).contains(&t.tm_mday) {
                    push_bytes(out, &mut pos, &[b' ', b'0' + (t.tm_mday as u8)])
                } else {
                    push_dec2(out, &mut pos, t.tm_mday)
                }
            }
            b'M' => push_dec2(out, &mut pos, t.tm_min),
            b'S' => push_dec2(out, &mut pos, t.tm_sec),
            b'Z' => push_bytes(out, &mut pos, b"UTC"),
            b'z' => push_bytes(out, &mut pos, b"+0000"),
            b'a' => push_bytes(out, &mut pos, WDAYS[t.tm_wday.rem_euclid(7) as usize]),
            b'b' | b'h' => push_bytes(out, &mut pos, MONTHS[t.tm_mon.rem_euclid(12) as usize]),
            b'F' | b'x' => {
                push_dec4(out, &mut pos, t.tm_year + 1900)
                    && push_bytes(out, &mut pos, b"-")
                    && push_dec2(out, &mut pos, t.tm_mon + 1)
                    && push_bytes(out, &mut pos, b"-")
                    && push_dec2(out, &mut pos, t.tm_mday)
            }
            b'R' => {
                push_dec2(out, &mut pos, t.tm_hour)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_min)
            }
            b'T' | b'X' => {
                push_dec2(out, &mut pos, t.tm_hour)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_min)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_sec)
            }
            b'r' => {
                let h12 = t.tm_hour.rem_euclid(12);
                push_dec2(out, &mut pos, if h12 == 0 { 12 } else { h12 })
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_min)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_sec)
                    && push_bytes(out, &mut pos, if t.tm_hour >= 12 { b" PM" } else { b" AM" })
            }
            b'c' => {
                push_bytes(out, &mut pos, WDAYS[t.tm_wday.rem_euclid(7) as usize])
                    && push_bytes(out, &mut pos, b" ")
                    && push_bytes(out, &mut pos, MONTHS[t.tm_mon.rem_euclid(12) as usize])
                    && push_bytes(out, &mut pos, b" ")
                    && push_dec2(out, &mut pos, t.tm_mday)
                    && push_bytes(out, &mut pos, b" ")
                    && push_dec2(out, &mut pos, t.tm_hour)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_min)
                    && push_bytes(out, &mut pos, b":")
                    && push_dec2(out, &mut pos, t.tm_sec)
                    && push_bytes(out, &mut pos, b" ")
                    && push_dec4(out, &mut pos, t.tm_year + 1900)
            }
            other => push_bytes(out, &mut pos, &[b'%', other]),
        };
        if !ok {
            return 0;
        }
    }
    *s.add(pos) = 0;
    pos
}

#[cfg(test)]
mod tests {
    use super::super::{
        decode_cmos_rtc_to_unix, RawCmosRtc, CMOS_HOUR_PM_BIT, CMOS_STATUS_B_24H,
        CMOS_STATUS_B_BINARY, REALTIME_EPOCH_BASE,
    };
    use super::*;

    fn zero_tm() -> Tm {
        Tm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        }
    }

    #[test]
    fn test_gmtime_r_negative_timestamps_and_cmos_rtc_decode() {
        // -1 -> 1969-12-31 23:59:59 UTC (Wednesday, wday = 3, yday = 364)
        let t_neg1: i64 = -1;
        let mut tm = zero_tm();
        let ret = unsafe { gmtime_r(&t_neg1, &mut tm) };
        assert!(!ret.is_null());
        assert_eq!(
            (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec),
            (69, 11, 31, 23, 59, 59)
        );
        assert_eq!((tm.tm_wday, tm.tm_yday), (3, 364));
        assert_eq!(unsafe { mktime(&mut tm) }, t_neg1);

        // Leap day before epoch: 1968-02-29 12:30:45 UTC (Thursday, wday = 4, yday = 59)
        // Days before 1970-01-01: 365 (1969) + 306 (Mar..Dec 1968) + 1 = 672 -> start of 1968-02-29 is -672*86400
        let t_leap68: i64 = -672 * SECS_PER_DAY + 12 * SECS_PER_HOUR + 30 * SECS_PER_MIN + 45;
        let mut tm_leap = zero_tm();
        unsafe { gmtime_r(&t_leap68, &mut tm_leap) };
        assert_eq!(
            (
                tm_leap.tm_year,
                tm_leap.tm_mon,
                tm_leap.tm_mday,
                tm_leap.tm_hour,
                tm_leap.tm_min,
                tm_leap.tm_sec,
            ),
            (68, 1, 29, 12, 30, 45)
        );
        assert_eq!((tm_leap.tm_wday, tm_leap.tm_yday), (4, 59));
        assert_eq!(unsafe { mktime(&mut tm_leap) }, t_leap68);

        // Exact negative day boundary: -86400 * 4 -> 1969-12-28 00:00:00 (Sunday, wday = 0)
        let t_sun: i64 = -4 * SECS_PER_DAY;
        let mut tm_sun = zero_tm();
        unsafe { gmtime_r(&t_sun, &mut tm_sun) };
        assert_eq!(
            (
                tm_sun.tm_year,
                tm_sun.tm_mon,
                tm_sun.tm_mday,
                tm_sun.tm_hour,
                tm_sun.tm_wday
            ),
            (69, 11, 28, 0, 0)
        );

        // MC146818 BCD 24h decode: 2026-09-30 14:53:20 UTC == 1_790_780_000
        let bcd_2026 = RawCmosRtc {
            sec: 0x20,
            min: 0x53,
            hour: 0x14,
            day: 0x30,
            mon: 0x09,
            year: 0x26,
            century: 0x20,
            status_b: CMOS_STATUS_B_24H,
        };
        assert_eq!(decode_cmos_rtc_to_unix(bcd_2026), Some(REALTIME_EPOCH_BASE));

        // MC146818 binary 12h PM decode: 2026-09-30 02:53:20 PM == 1_790_780_000
        let bin_12h = RawCmosRtc {
            sec: 20,
            min: 53,
            hour: 2 | CMOS_HOUR_PM_BIT,
            day: 30,
            mon: 9,
            year: 26,
            century: 20,
            status_b: CMOS_STATUS_B_BINARY,
        };
        assert_eq!(decode_cmos_rtc_to_unix(bin_12h), Some(REALTIME_EPOCH_BASE));

        // Uncalibrated pre-2024 CMOS RTC falls back cleanly (returns None)
        let pre_2024 = RawCmosRtc {
            year: 0x00,
            century: 0x20,
            ..bcd_2026
        };
        assert_eq!(decode_cmos_rtc_to_unix(pre_2024), None);
    }

    #[test]
    fn test_strftime_locale_and_12h_specs() {
        let mut tm = zero_tm();
        let ts: i64 = REALTIME_EPOCH_BASE as i64; // 2026-09-30 14:53:20 UTC (Wed)
        unsafe { gmtime_r(&ts, &mut tm) };
        let mut buf = [0u8; 96];
        let fmt = b"%x|%X|%R|%r|%I%p|%e|%c\0";
        let n = unsafe { strftime(buf.as_mut_ptr(), buf.len(), fmt.as_ptr(), &tm) };
        assert_eq!(
            &buf[..n],
            b"2026-09-30|14:53:20|14:53|02:53:20 PM|02PM|30|Wed Sep 30 14:53:20 2026"
        );
    }
}
