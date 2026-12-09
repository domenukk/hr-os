//! RFC 6265 origin-scoped HTTP cookie jar (`(domain, path, secure)`), RFC 9112
//! chunked transfer decoder (`saturating_add`), and HTTP response header/body finalization.

use super::*;

/// RFC 6265bis `SameSite` cookie enforcement policy (defaults to `Lax`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CookieSameSite {
    Lax,
    Strict,
    None,
}

#[derive(Clone)]
pub struct CookieEntry {
    pub partition: alloc::vec::Vec<u8>,
    pub name: alloc::vec::Vec<u8>,
    pub val: alloc::vec::Vec<u8>,
    pub domain: alloc::vec::Vec<u8>,
    pub host_only: bool,
    pub path: alloc::vec::Vec<u8>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: CookieSameSite,
    pub expires_epoch: Option<i64>,
}

const MAX_COOKIES_TOTAL: usize = 1024;
const MAX_COOKIES_PER_PARTITION: usize = 150;
const MAX_COOKIE_NAME_VAL_BYTES: usize = 4096;

static COOKIE_JAR_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut COOKIE_JAR: alloc::vec::Vec<CookieEntry> = alloc::vec::Vec::new();

struct CookieJarGuard;
impl CookieJarGuard {
    #[inline]
    fn acquire() -> Self {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        while COOKIE_JAR_LOCK.load(Relaxed) || COOKIE_JAR_LOCK.swap(true, Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for CookieJarGuard {
    #[inline]
    fn drop(&mut self) {
        COOKIE_JAR_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[inline]
unsafe fn current_cookie_epoch_secs() -> i64 {
    let mut ts = crate::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if crate::time::clock_gettime(0, &mut ts) != 0 {
        return 0;
    }
    ts.tv_sec
}

/// Resets the in-memory HTTP cookie jar.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn reset_cookie_jar() {
    let drained = {
        let _lock = CookieJarGuard::acquire();
        core::mem::take(crate::static_mut(&raw mut COOKIE_JAR))
    };
    drop(drained);
}

/// Removes all cookies whose `partition` starts with `prefix` and returns the removed count.
///
/// # Safety
/// Serializes updates to `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn clear_cookie_partition_prefix(prefix: &[u8]) -> usize {
    let mut removed = alloc::vec::Vec::new();
    {
        let _lock = CookieJarGuard::acquire();
        let jar = crate::static_mut(&raw mut COOKIE_JAR);
        let mut i = 0usize;
        while i < jar.len() {
            if jar[i].partition.starts_with(prefix) {
                removed.push(jar.swap_remove(i));
            } else {
                i += 1;
            }
        }
    }
    removed.len()
}

/// Counts active (non-expired) cookies whose `partition` starts with `prefix`.
///
/// # Safety
/// Serializes reads/evictions on `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn count_cookie_partition_prefix(prefix: &[u8]) -> usize {
    let now = current_cookie_epoch_secs();
    let _lock = CookieJarGuard::acquire();
    let jar = crate::static_mut(&raw mut COOKIE_JAR);
    jar.retain(|entry| !entry.expires_epoch.is_some_and(|exp| now >= exp));
    jar.iter()
        .filter(|entry| entry.partition.starts_with(prefix))
        .count()
}

fn try_clone_bytes(src: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    if let Err(_oom) = out.try_reserve_exact(src.len()) {
        return None;
    }
    out.extend_from_slice(src);
    Some(out)
}

fn try_clone_ascii_lower(src: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    if let Err(_oom) = out.try_reserve_exact(src.len()) {
        return None;
    }
    out.extend(src.iter().map(|&b| b.to_ascii_lowercase()));
    Some(out)
}

#[inline]
fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while !s.is_empty() && matches!(s[0], b' ' | b'\t') {
        s = &s[1..];
    }
    while !s.is_empty() && matches!(s[s.len() - 1], b' ' | b'\t') {
        s = &s[..s.len() - 1];
    }
    s
}

#[inline]
fn contains_cookie_crlf_or_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n' | b'\0') || (b < 0x20 && b != b'\t') || b == 0x7f)
}

#[inline]
fn is_valid_cookie_name_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|&b| {
            (0x21..=0x7e).contains(&b)
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

/// Multi-label effective TLDs (eTLDs / Public Suffix List entries) forbidden in `Domain=` and
/// X.509 wildcard SANs.
pub(crate) const MULTI_LABEL_PUBLIC_SUFFIXES: &[&[u8]] = &[
    b"co.uk",
    b"org.uk",
    b"gov.uk",
    b"ac.uk",
    b"net.uk",
    b"me.uk",
    b"ltd.uk",
    b"plc.uk",
    b"sch.uk",
    b"nhs.uk",
    b"police.uk",
    b"com.au",
    b"net.au",
    b"org.au",
    b"edu.au",
    b"gov.au",
    b"asn.au",
    b"id.au",
    b"co.jp",
    b"ne.jp",
    b"or.jp",
    b"go.jp",
    b"ac.jp",
    b"ed.jp",
    b"gr.jp",
    b"lg.jp",
    b"ad.jp",
    b"co.nz",
    b"org.nz",
    b"govt.nz",
    b"ac.nz",
    b"net.nz",
    b"co.za",
    b"org.za",
    b"gov.za",
    b"ac.za",
    b"co.in",
    b"net.in",
    b"org.in",
    b"gov.in",
    b"ac.in",
    b"co.kr",
    b"or.kr",
    b"go.kr",
    b"ac.kr",
    b"com.cn",
    b"net.cn",
    b"org.cn",
    b"gov.cn",
    b"edu.cn",
    b"com.tw",
    b"org.tw",
    b"gov.tw",
    b"edu.tw",
    b"com.hk",
    b"org.hk",
    b"gov.hk",
    b"edu.hk",
    b"com.sg",
    b"org.sg",
    b"gov.sg",
    b"edu.sg",
    b"com.br",
    b"net.br",
    b"org.br",
    b"gov.br",
    b"edu.br",
    b"com.mx",
    b"org.mx",
    b"gob.mx",
    b"edu.mx",
    b"com.ar",
    b"org.ar",
    b"gob.ar",
    b"com.tr",
    b"org.tr",
    b"gov.tr",
    b"edu.tr",
    b"co.il",
    b"org.il",
    b"gov.il",
    b"ac.il",
    b"github.io",
    b"gitlab.io",
    b"bitbucket.io",
    b"pages.dev",
    b"workers.dev",
    b"vercel.app",
    b"netlify.app",
    b"web.app",
    b"firebaseapp.com",
    b"herokuapp.com",
    b"appspot.com",
    b"cloudfront.net",
    b"amazonaws.com",
    b"azurewebsites.net",
    b"myshopify.com",
    b"blogspot.com",
    b"wordpress.com",
    b"duckdns.org",
    b"eu.org",
];

/// Returns `true` if `domain` (after stripping an optional leading `.`) is a single-label TLD
/// (`com`, `org`, `localhost`, etc.), malformed empty-label domain, or multi-label eTLD
/// (`co.uk`, `org.uk`, `gov.uk`, `ac.uk`, `com.au`, `co.jp`, `github.io`, etc.).
pub fn is_public_suffix_cookie_domain(domain: &[u8]) -> bool {
    let stripped = match domain.strip_prefix(b".") {
        Some(s) => s,
        None => domain,
    };
    if stripped.is_empty()
        || stripped.ends_with(b".")
        || !stripped.contains(&b'.')
        || stripped.split(|&b| b == b'.').any(|lbl| lbl.is_empty())
    {
        return true;
    }
    MULTI_LABEL_PUBLIC_SUFFIXES
        .iter()
        .any(|psl| stripped.eq_ignore_ascii_case(psl))
}

#[inline]
fn is_ipv4_literal_host(host: &[u8]) -> bool {
    !host.is_empty() && host.iter().all(|&b| b.is_ascii_digit() || b == b'.')
}

/// RFC 6265 §5.1.3 domain matching rejecting single-label TLDs and multi-label public suffixes.
pub fn cookie_domain_matches(req_host: &[u8], cookie_domain: &[u8]) -> bool {
    if req_host.is_empty()
        || cookie_domain.is_empty()
        || is_public_suffix_cookie_domain(cookie_domain)
    {
        return false;
    }
    if req_host.eq_ignore_ascii_case(cookie_domain) {
        return true;
    }
    if is_ipv4_literal_host(req_host) || req_host.contains(&b':') {
        return false;
    }
    if req_host.len() <= cookie_domain.len() + 1 {
        return false;
    }
    let split = req_host.len() - cookie_domain.len();
    req_host[split - 1] == b'.' && req_host[split..].eq_ignore_ascii_case(cookie_domain)
}

/// RFC 6265 §5.1.4 default-path calculation from `req_path`.
pub fn default_cookie_path(req_path: &[u8]) -> &[u8] {
    let clean = strip_query_and_fragment(req_path);
    if clean.len() <= 1 || clean[0] != b'/' {
        return b"/";
    }
    match clean[1..].iter().rposition(|&b| b == b'/') {
        Some(rel_last) => &clean[..1 + rel_last],
        None => b"/",
    }
}

/// RFC 6265 §5.1.4 path matching between `req_path` and `cookie_path`.
pub fn cookie_path_matches(req_path: &[u8], cookie_path: &[u8]) -> bool {
    let clean = strip_query_and_fragment(req_path);
    let eff_req = if clean.is_empty() || clean[0] != b'/' {
        &b"/"[..]
    } else {
        clean
    };
    if eff_req == cookie_path {
        return true;
    }
    if eff_req.len() > cookie_path.len() && eff_req.starts_with(cookie_path) {
        return cookie_path.ends_with(b"/") || eff_req[cookie_path.len()] == b'/';
    }
    false
}

fn parse_month_abbrev(tok: &[u8]) -> Option<u32> {
    if tok.len() < 3 {
        return None;
    }
    let m = [
        tok[0].to_ascii_lowercase(),
        tok[1].to_ascii_lowercase(),
        tok[2].to_ascii_lowercase(),
    ];
    match &m {
        b"jan" => Some(1),
        b"feb" => Some(2),
        b"mar" => Some(3),
        b"apr" => Some(4),
        b"may" => Some(5),
        b"jun" => Some(6),
        b"jul" => Some(7),
        b"aug" => Some(8),
        b"sep" => Some(9),
        b"oct" => Some(10),
        b"nov" => Some(11),
        b"dec" => Some(12),
        _ => None,
    }
}

fn parse_ascii_u32_bounded(s: &[u8], max_digits: usize) -> Option<u32> {
    if s.is_empty() || s.len() > max_digits || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

/// Howard Hinnant O(1) Gregorian `days_from_civil(year, month, day)` relative to `1970-01-01`.
#[inline]
const fn cookie_days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = month as i64;
    let d = day as i64;
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// RFC 6265 §5.1.1 cookie `Expires` date parser returning UTC UNIX epoch seconds.
pub fn parse_http_cookie_date(raw: &[u8]) -> Option<i64> {
    let mut day: Option<u32> = None;
    let mut month: Option<u32> = None;
    let mut year: Option<i64> = None;
    let mut hms: Option<(u32, u32, u32)> = None;

    let is_delim = |b: u8| {
        b == 0x09
            || (0x20..=0x2F).contains(&b)
            || (0x3B..=0x40).contains(&b)
            || (0x5B..=0x60).contains(&b)
            || (0x7B..=0x7E).contains(&b)
    };

    let mut i = 0usize;
    while i < raw.len() {
        while i < raw.len() && is_delim(raw[i]) {
            i += 1;
        }
        let start = i;
        while i < raw.len() && !is_delim(raw[i]) {
            i += 1;
        }
        let tok = &raw[start..i];
        if tok.is_empty() {
            break;
        }
        if hms.is_none() && tok.contains(&b':') {
            let mut parts = tok.split(|&b| b == b':');
            let (Some(hs), Some(ms), Some(ss), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return None;
            };
            let hh = parse_ascii_u32_bounded(hs, 2)?;
            let mm = parse_ascii_u32_bounded(ms, 2)?;
            let sec_digits_end = match ss.iter().position(|b| !b.is_ascii_digit()) {
                Some(pos) => pos,
                None => ss.len(),
            };
            let sec = parse_ascii_u32_bounded(&ss[..sec_digits_end], 2)?;
            hms = Some((hh, mm, sec));
            continue;
        }
        if day.is_none() && (1..=2).contains(&tok.len()) && tok.iter().all(u8::is_ascii_digit) {
            day = parse_ascii_u32_bounded(tok, 2);
            continue;
        }
        if month.is_none() {
            if let Some(m) = parse_month_abbrev(tok) {
                month = Some(m);
                continue;
            }
        }
        if year.is_none() && (2..=4).contains(&tok.len()) && tok.iter().all(u8::is_ascii_digit) {
            let mut y = i64::from(parse_ascii_u32_bounded(tok, 4)?);
            if tok.len() == 2 {
                y += if (70..=99).contains(&y) { 1900 } else { 2000 };
            }
            year = Some(y);
        }
    }

    let (d, m, y, (hh, mm, ss)) = (day?, month?, year?, hms?);
    if y < 1601 || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d > max_day {
        return None;
    }
    cookie_days_from_civil(y, m, d)
        .checked_mul(86_400)?
        .checked_add(i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss))
}

fn parse_max_age_seconds(val: &[u8]) -> Option<i64> {
    if val.is_empty() {
        return None;
    }
    let (neg, digits) = if let Some(rest) = val.strip_prefix(b"-") {
        (true, rest)
    } else {
        (false, val)
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if neg {
        return Some(-1);
    }
    let mut acc: i64 = 0;
    for &b in digits {
        acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
    }
    Some(acc)
}

/// Computes the registrable domain (`eTLD+1`) for RFC 6265bis same-site comparison.
fn registrable_site_domain(host: &[u8]) -> &[u8] {
    let h = match host.strip_suffix(b".") {
        Some(s) => s,
        None => host,
    };
    if h.is_empty() || is_ipv4_literal_host(h) || h.contains(&b':') || !h.contains(&b'.') {
        return h;
    }
    let psl_labels = MULTI_LABEL_PUBLIC_SUFFIXES
        .iter()
        .find(|psl| {
            h.len() > psl.len() + 1
                && h[h.len() - psl.len() - 1] == b'.'
                && h[h.len() - psl.len()..].eq_ignore_ascii_case(psl)
        })
        .map_or(1usize, |psl| psl.iter().filter(|&&b| b == b'.').count() + 1);
    let needed_dots = psl_labels + 1;
    let mut dots = 0usize;
    for idx in (0..h.len()).rev() {
        if h[idx] == b'.' {
            dots += 1;
            if dots == needed_dots {
                return &h[idx + 1..];
            }
        }
    }
    h
}

/// Returns `true` iff `req_host` and `site_host` share the same RFC 6265bis registrable site.
pub fn is_same_cookie_site(req_host: &[u8], site_host: &[u8]) -> bool {
    if req_host.is_empty() || site_host.is_empty() {
        return false;
    }
    registrable_site_domain(req_host).eq_ignore_ascii_case(registrable_site_domain(site_host))
}

struct ParsedCookieAttrs {
    is_delete: bool,
    cookie_secure: bool,
    cookie_http_only: bool,
    same_site: CookieSameSite,
    expires_epoch: Option<i64>,
    host_only: bool,
    saw_domain_attr: bool,
    saw_path_attr: bool,
    domain: alloc::vec::Vec<u8>,
    path: alloc::vec::Vec<u8>,
}

fn parse_set_cookie_attributes(
    attr_tail: Option<&[u8]>,
    req_host: &[u8],
    req_path: &[u8],
    now_epoch: i64,
) -> Option<ParsedCookieAttrs> {
    let domain = try_clone_ascii_lower(req_host)?;
    let path = try_clone_bytes(default_cookie_path(req_path))?;

    let mut out = ParsedCookieAttrs {
        is_delete: false,
        cookie_secure: false,
        cookie_http_only: false,
        same_site: CookieSameSite::Lax,
        expires_epoch: None,
        host_only: true,
        saw_domain_attr: false,
        saw_path_attr: false,
        domain,
        path,
    };
    let Some(tail) = attr_tail else {
        return Some(out);
    };
    let mut max_age_expiry: Option<i64> = None;
    let mut expires_attr: Option<i64> = None;
    for raw_attr in tail.split(|&b| b == b';') {
        let attr = trim_ascii_ws(raw_attr);
        if attr.is_empty() {
            continue;
        }
        if attr.eq_ignore_ascii_case(b"secure") {
            out.cookie_secure = true;
        } else if attr.eq_ignore_ascii_case(b"httponly") {
            out.cookie_http_only = true;
        } else if let Some(aeq) = attr.iter().position(|&b| b == b'=') {
            let aname = trim_ascii_ws(&attr[..aeq]);
            let aval = trim_ascii_ws(&attr[aeq + 1..]);
            if aname.eq_ignore_ascii_case(b"max-age") {
                if let Some(delta) = parse_max_age_seconds(aval) {
                    max_age_expiry = Some(if delta <= 0 {
                        i64::MIN
                    } else {
                        now_epoch.saturating_add(delta)
                    });
                }
            } else if aname.eq_ignore_ascii_case(b"expires") {
                if let Some(exp) = parse_http_cookie_date(aval) {
                    expires_attr = Some(exp);
                }
            } else if aname.eq_ignore_ascii_case(b"samesite") {
                if aval.eq_ignore_ascii_case(b"strict") {
                    out.same_site = CookieSameSite::Strict;
                } else if aval.eq_ignore_ascii_case(b"none") {
                    out.same_site = CookieSameSite::None;
                } else {
                    out.same_site = CookieSameSite::Lax;
                }
            } else if aname.eq_ignore_ascii_case(b"domain") {
                let stripped = match aval.strip_prefix(b".") {
                    Some(s) => s,
                    None => aval,
                };
                if stripped.is_empty()
                    || is_public_suffix_cookie_domain(stripped)
                    || is_ipv4_literal_host(stripped)
                    || !cookie_domain_matches(req_host, stripped)
                {
                    return None;
                }
                out.domain = try_clone_ascii_lower(stripped)?;
                out.host_only = false;
                out.saw_domain_attr = true;
            } else if aname.eq_ignore_ascii_case(b"path") {
                if !aval.starts_with(b"/") {
                    return None;
                }
                out.path = try_clone_bytes(aval)?;
                out.saw_path_attr = true;
            }
        }
    }
    // RFC 6265 §5.3 step 3: `Max-Age` takes precedence over `Expires`.
    if let Some(exp) = max_age_expiry.or(expires_attr) {
        if exp <= now_epoch {
            out.is_delete = true;
        } else {
            out.expires_epoch = Some(exp);
        }
    }
    // RFC 6265bis §5.6: `SameSite=None` cookies MUST carry the `Secure` attribute.
    if out.same_site == CookieSameSite::None && !out.cookie_secure {
        return None;
    }
    Some(out)
}

unsafe fn upsert_or_delete_cookie_entry(
    partition: &[u8],
    name: &[u8],
    val: &[u8],
    attrs: ParsedCookieAttrs,
    is_https: bool,
    from_non_http_script: bool,
    now_epoch: i64,
) {
    // Non-HTTP APIs (e.g. `document.cookie`) may never set `HttpOnly`.
    if from_non_http_script && attrs.cookie_http_only {
        return;
    }
    if !attrs.is_delete && name.len().saturating_add(val.len()) > MAX_COOKIE_NAME_VAL_BYTES {
        return;
    }
    let Some(val_owned) = try_clone_bytes(val) else {
        return;
    };
    let name_owned = if attrs.is_delete {
        None
    } else {
        match try_clone_bytes(name) {
            Some(v) => Some(v),
            None => return,
        }
    };
    let partition_owned = if attrs.is_delete {
        None
    } else {
        match try_clone_bytes(partition) {
            Some(v) => Some(v),
            None => return,
        }
    };
    let _lock = CookieJarGuard::acquire();
    let jar = crate::static_mut(&raw mut COOKIE_JAR);
    if let Some(pos) = jar.iter().position(|entry| {
        entry.partition.as_slice() == partition
            && entry.name.as_slice() == name
            && entry.host_only == attrs.host_only
            && entry.domain.eq_ignore_ascii_case(&attrs.domain)
            && entry.path.as_slice() == attrs.path.as_slice()
    }) {
        let entry = &mut jar[pos];
        if (entry.secure && !is_https) || (entry.http_only && from_non_http_script) {
            return;
        }
        if attrs.is_delete {
            jar.swap_remove(pos);
        } else {
            entry.val = val_owned;
            entry.secure = attrs.cookie_secure;
            entry.http_only = attrs.cookie_http_only;
            entry.same_site = attrs.same_site;
            entry.expires_epoch = attrs.expires_epoch;
        }
        return;
    }
    if !attrs.is_delete {
        // Reclaim expired entries and enforce bounded per-partition / global FIFO caps.
        jar.retain(|entry| !entry.expires_epoch.is_some_and(|exp| now_epoch >= exp));
        let part_count = jar
            .iter()
            .filter(|entry| entry.partition.as_slice() == partition)
            .count();
        if part_count >= MAX_COOKIES_PER_PARTITION {
            if let Some(oldest) = jar
                .iter()
                .position(|entry| entry.partition.as_slice() == partition)
            {
                jar.remove(oldest);
            }
        }
        if jar.len() >= MAX_COOKIES_TOTAL {
            jar.remove(0);
        }
        let (Some(name_vec), Some(part_vec)) = (name_owned, partition_owned) else {
            return;
        };
        if let Err(_oom) = jar.try_reserve(1) {
            return;
        }
        jar.push(CookieEntry {
            partition: part_vec,
            name: name_vec,
            val: val_owned,
            domain: attrs.domain,
            host_only: attrs.host_only,
            path: attrs.path,
            secure: attrs.cookie_secure,
            http_only: attrs.cookie_http_only,
            same_site: attrs.same_site,
            expires_epoch: attrs.expires_epoch,
        });
    }
}

/// Partition-aware `Set-Cookie` processor enforcing per-tab/per-site jar isolation plus
/// `Expires`, `Max-Age`, `Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-`, and PSL `Domain=`.
///
/// # Safety
/// Serializes updates to `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn process_set_cookie_with_partition(
    header: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    from_non_http_script: bool,
    now_epoch: i64,
    partition: &[u8],
) {
    if req_host.is_empty()
        || contains_cookie_crlf_or_ctl(header)
        || contains_cookie_crlf_or_ctl(req_host)
    {
        return;
    }
    let s = trim_ascii_ws(header);
    let semi_pos = match s.iter().position(|&b| b == b';') {
        Some(pos) => pos,
        None => s.len(),
    };
    let nv_part = trim_ascii_ws(&s[..semi_pos]);
    let Some(eq_pos) = nv_part.iter().position(|&b| b == b'=') else {
        return;
    };
    let name = trim_ascii_ws(&nv_part[..eq_pos]);
    let val = trim_ascii_ws(&nv_part[eq_pos + 1..]);
    if !is_valid_cookie_name_token(name) {
        return;
    }
    let attr_tail = (semi_pos < s.len()).then_some(&s[semi_pos + 1..]);
    let Some(attrs) = parse_set_cookie_attributes(attr_tail, req_host, req_path, now_epoch) else {
        return;
    };

    if attrs.cookie_secure && !is_https {
        return;
    }
    if starts_with_ignore_ascii_case(name, b"__secure-") && (!attrs.cookie_secure || !is_https) {
        return;
    }
    if starts_with_ignore_ascii_case(name, b"__host-")
        && (!attrs.cookie_secure
            || !is_https
            || attrs.saw_domain_attr
            || !attrs.saw_path_attr
            || attrs.path.as_slice() != b"/")
    {
        return;
    }
    upsert_or_delete_cookie_entry(
        partition,
        name,
        val,
        attrs,
        is_https,
        from_non_http_script,
        now_epoch,
    );
}

/// Origin/script/clock-parameterized `Set-Cookie` processor in the default (`""`) cookie jar.
///
/// # Safety
/// Serializes updates to `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn process_set_cookie_with_options(
    header: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    from_non_http_script: bool,
    now_epoch: i64,
) {
    process_set_cookie_with_partition(
        header,
        req_host,
        req_path,
        is_https,
        from_non_http_script,
        now_epoch,
        b"",
    );
}

/// Parses and stores an HTTP `Set-Cookie:` header value scoped to `(partition, req_host, req_path, is_https)`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn process_set_cookie_header_for_origin_partitioned(
    header: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    partition: &[u8],
) {
    process_set_cookie_with_partition(
        header,
        req_host,
        req_path,
        is_https,
        false,
        current_cookie_epoch_secs(),
        partition,
    );
}

/// Parses and stores an HTTP `Set-Cookie:` header value scoped strictly to `(req_host, req_path, is_https)`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn process_set_cookie_header_for_origin(
    header: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
) {
    process_set_cookie_header_for_origin_partitioned(header, req_host, req_path, is_https, b"");
}

/// Context parameters for formatting outgoing cookies (enforcing `Expires`, `HttpOnly`, `SameSite`).
#[derive(Copy, Clone)]
pub struct CookieRequestContext<'a> {
    pub req_host: &'a [u8],
    pub req_path: &'a [u8],
    pub is_https: bool,
    pub site_for_cookies: Option<&'a [u8]>,
    pub is_top_level_safe_nav: bool,
    pub for_non_http_script: bool,
    pub now_epoch: i64,
}

/// Formats `Cookie: ...\r\n` enforcing `(partition, domain, path, secure, expires, HttpOnly, SameSite)`.
///
/// # Safety
/// Serializes reads/evictions on `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn write_cookie_header_with_context_partitioned(
    ctx: &CookieRequestContext<'_>,
    partition: &[u8],
    out: &mut [u8],
) -> usize {
    if ctx.req_host.is_empty() {
        return 0;
    }
    let is_cross_site = ctx
        .site_for_cookies
        .is_some_and(|site| !is_same_cookie_site(ctx.req_host, site));
    let prefix = b"Cookie: ";
    let mut pos = 0usize;
    let mut first = true;
    let _lock = CookieJarGuard::acquire();
    let jar = crate::static_mut(&raw mut COOKIE_JAR);
    jar.retain(|entry| !entry.expires_epoch.is_some_and(|exp| ctx.now_epoch >= exp));
    for entry in jar.iter() {
        if entry.partition.as_slice() != partition {
            continue;
        }
        if entry.secure && !ctx.is_https {
            continue;
        }
        if entry.http_only && ctx.for_non_http_script {
            continue;
        }
        if is_cross_site {
            match entry.same_site {
                CookieSameSite::Strict => continue,
                CookieSameSite::Lax if !ctx.is_top_level_safe_nav => continue,
                CookieSameSite::None if !(entry.secure && ctx.is_https) => continue,
                CookieSameSite::Lax | CookieSameSite::None => {}
            }
        }
        let c_dom = entry.domain.as_slice();
        let dom_ok = if entry.host_only {
            ctx.req_host.eq_ignore_ascii_case(c_dom)
        } else {
            cookie_domain_matches(ctx.req_host, c_dom)
        };
        if !dom_ok || !cookie_path_matches(ctx.req_path, entry.path.as_slice()) {
            continue;
        }

        let nlen = entry.name.len();
        let vlen = entry.val.len();
        let sep: &[u8] = if first { prefix } else { b"; " };
        let Some(needed) = pos
            .checked_add(sep.len())
            .and_then(|p| p.checked_add(nlen))
            .and_then(|p| p.checked_add(1))
            .and_then(|p| p.checked_add(vlen))
            .and_then(|p| p.checked_add(2))
        else {
            continue;
        };
        if needed > out.len() {
            continue;
        }
        out[pos..pos + sep.len()].copy_from_slice(sep);
        pos += sep.len();
        first = false;
        out[pos..pos + nlen].copy_from_slice(entry.name.as_slice());
        pos += nlen;
        out[pos] = b'=';
        pos += 1;
        out[pos..pos + vlen].copy_from_slice(entry.val.as_slice());
        pos += vlen;
    }
    if !first && pos + 2 <= out.len() {
        out[pos..pos + 2].copy_from_slice(b"\r\n");
        pos += 2;
    }
    pos
}

/// Formats `Cookie: ...\r\n` in the default (`""`) jar.
///
/// # Safety
/// Serializes reads/evictions on `COOKIE_JAR` under `COOKIE_JAR_LOCK`.
pub unsafe fn write_cookie_header_with_context(
    ctx: &CookieRequestContext<'_>,
    out: &mut [u8],
) -> usize {
    write_cookie_header_with_context_partitioned(ctx, b"", out)
}

/// Stores a script-originated (`document.cookie`) cookie in `partition` (`from_non_http_script = true`).
pub(crate) unsafe fn process_script_cookie_partitioned(
    header: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    partition: &[u8],
) {
    process_set_cookie_with_partition(
        header,
        req_host,
        req_path,
        is_https,
        true,
        current_cookie_epoch_secs(),
        partition,
    );
}

/// Formats `Cookie: ...\r\n` enforcing `credentials`, `SameSite`, and `partition` isolation.
pub(crate) unsafe fn write_cookie_header_for_request_partitioned(
    method: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    extra_headers: &[u8],
    is_https: bool,
    meta: Option<&HttpResponseMeta>,
    out: &mut [u8],
) -> usize {
    if meta.is_some_and(|m| !m.include_credentials) {
        return 0;
    }
    let partition = meta.map_or(&[][..], |m| m.cookie_partition_slice());
    let site = meta
        .and_then(|m| m.cookie_initiator_opt())
        .or_else(|| extract_cookie_initiator_site(extra_headers));
    let safe_method = method.eq_ignore_ascii_case(b"GET") || method.eq_ignore_ascii_case(b"HEAD");
    let has_origin_hdr = extra_headers.split(|&b| b == b'\n').any(|raw| {
        let line = strip_trailing_cr(raw);
        line.iter()
            .position(|&b| b == b':')
            .is_some_and(|c| trim_ascii_ws(&line[..c]).eq_ignore_ascii_case(b"origin"))
    });
    let is_top_safe = match meta.and_then(|m| m.top_level_safe_nav_override) {
        Some(v) => v,
        None => safe_method && !has_origin_hdr,
    };
    write_cookie_header_with_context_partitioned(
        &CookieRequestContext {
            req_host,
            req_path,
            is_https,
            site_for_cookies: site,
            is_top_level_safe_nav: is_top_safe,
            for_non_http_script: false,
            now_epoch: current_cookie_epoch_secs(),
        },
        partition,
        out,
    )
}

/// Extracts initiator hostname from an `Origin:` or `Referer:` request header for `SameSite` checks.
pub(crate) fn extract_cookie_initiator_site(extra_headers: &[u8]) -> Option<&[u8]> {
    for raw_line in extra_headers.split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = trim_ascii_ws(&line[..colon]);
        if !name.eq_ignore_ascii_case(b"origin") && !name.eq_ignore_ascii_case(b"referer") {
            continue;
        }
        let val = trim_ascii_ws(&line[colon + 1..]);
        if val.eq_ignore_ascii_case(b"null") {
            return Some(b"null.invalid");
        }
        let rest = if val.len() >= 8 && val[..8].eq_ignore_ascii_case(b"https://") {
            &val[8..]
        } else if val.len() >= 7 && val[..7].eq_ignore_ascii_case(b"http://") {
            &val[7..]
        } else {
            continue;
        };
        let auth_end = match rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
            Some(pos) => pos,
            None => rest.len(),
        };
        let auth = &rest[..auth_end];
        let host = if auth.starts_with(b"[") {
            auth.iter()
                .position(|&b| b == b']')
                .map_or(auth, |c| &auth[..=c])
        } else {
            auth.iter()
                .position(|&b| b == b':')
                .map_or(auth, |c| &auth[..c])
        };
        if !host.is_empty() {
            return Some(host);
        }
    }
    None
}

/// Formats the `Cookie: ...\r\n` header strictly matching `(req_host, req_path, is_https)`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn write_cookie_header_for_origin(
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    out: &mut [u8],
) -> usize {
    write_cookie_header_with_context(
        &CookieRequestContext {
            req_host,
            req_path,
            is_https,
            site_for_cookies: None,
            is_top_level_safe_nav: true,
            for_non_http_script: false,
            now_epoch: current_cookie_epoch_secs(),
        },
        out,
    )
}

#[cfg(test)]
mod dynamic_cookie_tests {
    use super::*;

    #[test]
    fn test_dynamic_cookie_jar_beyond_old_caps_and_skip_oversized_first() {
        unsafe {
            let set_c = |h: &[u8]| {
                process_set_cookie_with_options(h, b"app.example.com", b"/", true, false, 1_000)
            };
            reset_cookie_jar();
            let mut hdr = alloc::vec::Vec::from(&b"big_cookie="[..]);
            hdr.extend(core::iter::repeat_n(b'V', 220));
            hdr.extend_from_slice(b"; Path=/; Secure");
            set_c(&hdr);
            for i in 0..40u32 {
                let mut h = alloc::vec::Vec::from(&b"c"[..]);
                let mut num = [0u8; 10];
                h.extend_from_slice(crate::format_u32(i, &mut num));
                h.extend_from_slice(b"=ok; Path=/; Secure");
                set_c(&h);
            }
            let ctx = CookieRequestContext {
                req_host: b"app.example.com",
                req_path: b"/",
                is_https: true,
                site_for_cookies: None,
                is_top_level_safe_nav: true,
                for_non_http_script: false,
                now_epoch: 1_000,
            };
            let mut small_out = [0u8; 64];
            let n_small = write_cookie_header_with_context(&ctx, &mut small_out);
            assert!(n_small > 0);
            let text = core::str::from_utf8(&small_out[..n_small]).expect("valid UTF-8");
            assert!(text.starts_with("Cookie: c0=ok") && text.ends_with("\r\n"));

            let mut big_out = alloc::vec![0u8; 4096];
            let n_big = write_cookie_header_with_context(&ctx, &mut big_out);
            let big_text = core::str::from_utf8(&big_out[..n_big]).expect("valid UTF-8");
            assert!(big_text.contains("big_cookie=") && big_text.contains("c39=ok"));

            // Oversized in-place update must be rejected and preserve the existing short value.
            reset_cookie_jar();
            set_c(b"sid=short; Path=/; Secure");
            let mut oversized = alloc::vec::Vec::from(&b"sid="[..]);
            oversized.extend(core::iter::repeat_n(b'X', MAX_COOKIE_NAME_VAL_BYTES));
            oversized.extend_from_slice(b"; Path=/; Secure");
            set_c(&oversized);
            let mut chk = alloc::vec![0u8; MAX_COOKIE_NAME_VAL_BYTES + 256];
            let n_chk = write_cookie_header_with_context(&ctx, &mut chk);
            assert_eq!(&chk[..n_chk], b"Cookie: sid=short\r\n");
            reset_cookie_jar();
        }
    }
}
