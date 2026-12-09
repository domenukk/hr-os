//! Bounds-checked RFC 1035 DNS resolver (enforcing source IP/port `10.0.2.3:53`, TXID,
//! Question `QNAME` & Answer RR owner `NAME` matching, `<= 16` compression-pointer hops, and
//! fail-closed `None` / `EAI_NONAME` on `NXDOMAIN`), FNV-1a DNS cache, `getaddrinfo`, and `select()`.

use super::*;

const MAX_DNS_QNAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_WIRE_PKT_LEN: usize = 1472;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const MAX_ETH_FRAME_LEN: usize = 1514;
/// Maximum RFC 1035 DNS name compression pointer hops (`<= 16`).
pub const MAX_DNS_POINTER_HOPS: usize = 16;
const MAX_IN_PACKET_CNAME_STEPS: usize = 8;

#[inline(never)]
pub(crate) const fn fnv1a_ascii_lower(hostname: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < hostname.len() {
        let b = hostname[i].to_ascii_lowercase();
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

/// Default DNS cache TTL (5 minutes) for static/synthetic entries when wire TTL is unspecified.
pub const DEFAULT_DNS_CACHE_TTL_SECS: u32 = 300;
/// Upper bound on cached DNS RR TTLs (24 hours) to avoid multi-year overflow or stale pinning.
pub const MAX_DNS_CACHE_TTL_SECS: u32 = 86_400;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const NANOS_PER_SEC: u128 = 1_000_000_000;

#[derive(Copy, Clone)]
struct DnsCacheEntry {
    valid: bool,
    hash: u32,
    len: usize,
    host: [u8; 128],
    ip: u32,
    expires_ns: u128,
}

const EMPTY_DNS_ENTRY: DnsCacheEntry = DnsCacheEntry {
    valid: false,
    hash: 0,
    len: 0,
    host: [0; 128],
    ip: 0,
    expires_ns: 0,
};

pub(crate) const DNS_CACHE_CAP: usize = 16;
static DNS_CACHE_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut DNS_CACHE: [DnsCacheEntry; DNS_CACHE_CAP] = [EMPTY_DNS_ENTRY; DNS_CACHE_CAP];
static mut DNS_CACHE_CURSOR: usize = 0;

struct DnsCacheGuard;
impl DnsCacheGuard {
    #[inline]
    fn acquire() -> Self {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        while DNS_CACHE_LOCK.load(Relaxed) || DNS_CACHE_LOCK.swap(true, Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for DnsCacheGuard {
    #[inline]
    fn drop(&mut self) {
        DNS_CACHE_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[inline]
unsafe fn dns_monotonic_now_ns() -> u128 {
    crate::pthread::read_clock_nanos(1)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn reset_dns_cache() {
    let _lock = DnsCacheGuard::acquire();
    DNS_CACHE = [EMPTY_DNS_ENTRY; DNS_CACHE_CAP];
    DNS_CACHE_CURSOR = 0;
}

#[inline]
fn strip_dns_trailing_dots(mut host: &[u8]) -> &[u8] {
    while let Some(rest) = host.strip_suffix(b".") {
        host = rest;
    }
    host
}

#[inline]
pub(crate) unsafe fn dns_cache_lookup_at(hostname: &[u8], len: usize, now_ns: u128) -> Option<u32> {
    if len == 0 || len > 128 || len > hostname.len() {
        return None;
    }
    let norm = strip_dns_trailing_dots(&hostname[..len]);
    let nlen = norm.len();
    if nlen == 0 {
        return None;
    }
    let target_hash = fnv1a_ascii_lower(norm);
    let _lock = DnsCacheGuard::acquire();
    for entry in crate::static_mut(&raw mut DNS_CACHE).iter_mut() {
        if entry.valid
            && entry.hash == target_hash
            && entry.len == nlen
            && entry.host[..nlen].eq_ignore_ascii_case(norm)
        {
            if now_ns >= entry.expires_ns {
                *entry = EMPTY_DNS_ENTRY;
                return None;
            }
            return Some(entry.ip);
        }
    }
    None
}

#[inline]
pub(crate) unsafe fn dns_cache_lookup(hostname: &[u8], len: usize) -> Option<u32> {
    dns_cache_lookup_at(hostname, len, dns_monotonic_now_ns())
}

/// Inserts `(hostname, ip)` with an explicit RFC 1035 RR `ttl_secs` sampled at `now_ns`.
/// Strictly refuses to cache `ttl_secs == 0` (and evicts any stale entry for `hostname`).
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn dns_cache_insert_with_ttl_at(
    hostname: &[u8],
    len: usize,
    ip: u32,
    ttl_secs: u32,
    now_ns: u128,
) {
    if len == 0 || len > 128 || len > hostname.len() || ip == 0 {
        return;
    }
    let norm = strip_dns_trailing_dots(&hostname[..len]);
    let nlen = norm.len();
    if nlen == 0 {
        return;
    }
    let target_hash = fnv1a_ascii_lower(norm);
    let _lock = DnsCacheGuard::acquire();
    if ttl_secs == 0 {
        for entry in crate::static_mut(&raw mut DNS_CACHE).iter_mut() {
            if entry.valid
                && entry.hash == target_hash
                && entry.len == nlen
                && entry.host[..nlen].eq_ignore_ascii_case(norm)
            {
                *entry = EMPTY_DNS_ENTRY;
            }
        }
        return;
    }
    let capped_ttl = ttl_secs.min(MAX_DNS_CACHE_TTL_SECS) as u128;
    let expires_ns = now_ns.saturating_add(capped_ttl.saturating_mul(NANOS_PER_SEC));
    for entry in crate::static_mut(&raw mut DNS_CACHE).iter_mut() {
        if entry.valid
            && entry.hash == target_hash
            && entry.len == nlen
            && entry.host[..nlen].eq_ignore_ascii_case(norm)
        {
            entry.ip = ip;
            entry.expires_ns = expires_ns;
            return;
        }
    }
    let slot = DNS_CACHE_CURSOR % DNS_CACHE_CAP;
    DNS_CACHE_CURSOR = DNS_CACHE_CURSOR.wrapping_add(1);
    DNS_CACHE[slot].valid = true;
    DNS_CACHE[slot].hash = target_hash;
    DNS_CACHE[slot].len = nlen;
    DNS_CACHE[slot].host[..nlen].copy_from_slice(norm);
    DNS_CACHE[slot].ip = ip;
    DNS_CACHE[slot].expires_ns = expires_ns;
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
#[inline]
pub(crate) unsafe fn dns_cache_insert_with_ttl(
    hostname: &[u8],
    len: usize,
    ip: u32,
    ttl_secs: u32,
) {
    dns_cache_insert_with_ttl_at(hostname, len, ip, ttl_secs, dns_monotonic_now_ns());
}

#[cfg(test)]
#[inline]
pub(crate) unsafe fn dns_cache_insert(hostname: &[u8], len: usize, ip: u32) {
    dns_cache_insert_with_ttl(hostname, len, ip, DEFAULT_DNS_CACHE_TTL_SECS);
}

#[inline]
pub const fn pack_ipv4_le(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

#[inline]
pub fn is_exact_localhost(host: &[u8]) -> bool {
    let trimmed = host
        .iter()
        .position(|&b| b == 0)
        .map_or(host, |nul| &host[..nul]);
    trimmed.eq_ignore_ascii_case(b"localhost") || trimmed.eq_ignore_ascii_case(b"localhost.")
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DnsWireQueryStatus {
    Resolved { ip: u32, ttl_secs: u32 },
    NegativeAnswer,
    TransportUnreachable,
}

/// Resolves `hostname` to `Some(ipv4_octets)` or `None` when DNS fails / returns `NXDOMAIN`
/// (never falling back to `10.0.2.2`).
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn resolve_hostname_opt(hostname: &[u8]) -> Option<[u8; 4]> {
    let host_trimmed = hostname
        .iter()
        .position(|&b| b == 0)
        .map_or(hostname, |nul| &hostname[..nul]);
    let host_no_dot = strip_dns_trailing_dots(host_trimmed);
    if host_no_dot.is_empty()
        || host_no_dot.contains(&b'%')
        || host_no_dot.starts_with(b"[")
        || host_no_dot.contains(&b':')
        || host_no_dot.iter().any(|&b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    if is_exact_localhost(host_trimmed)
        || host_no_dot.eq_ignore_ascii_case(b"localhost")
        || (host_no_dot.len() > 10
            && host_no_dot[host_no_dot.len() - 10..].eq_ignore_ascii_case(b".localhost"))
    {
        return Some([127, 0, 0, 1]);
    }
    if host_no_dot[0].is_ascii_digit() {
        if let Some(parsed) = parse_ipv4(host_no_dot, host_no_dot.len()) {
            return Some(parsed.to_le_bytes());
        }
        if host_no_dot.iter().all(|&b| b.is_ascii_digit() || b == b'.') {
            return None;
        }
    }
    if let Some(cached_ip) = dns_cache_lookup(host_no_dot, host_no_dot.len()) {
        return Some(cached_ip.to_le_bytes());
    }

    // AArch64 EL0t `servo_user` routes all external HTTP/HTTPS via `HROS_SYS_AVF_HTTP_FETCH`
    // (`virtio-vsock`) and must never touch Ring-0 E1000 `NET_PKT_OUTBOUND` (`0x40b0_0000`).
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    {
        None
    }
    #[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
    {
        let _dhcp_lease = ensure_dhcp_lease_configured();
        let dns_status = {
            let _dns_wire = lock_dns_wire();
            dns_query_resolve_detailed(host_no_dot, host_no_dot.len(), 0)
        };
        match dns_status {
            DnsWireQueryStatus::Resolved { ip, ttl_secs } => {
                dns_cache_insert_with_ttl(host_no_dot, host_no_dot.len(), ip, ttl_secs);
                Some(ip.to_le_bytes())
            }
            DnsWireQueryStatus::NegativeAnswer | DnsWireQueryStatus::TransportUnreachable => None,
        }
    }
}

/// Resolves `hostname` to a packed little-endian IPv4 `u32`, returning `0` on `NXDOMAIN`/failure.
pub(crate) unsafe fn resolve_hostname(hostname: &[u8], len: usize) -> u32 {
    let clamped_len = len.min(hostname.len());
    match resolve_hostname_opt(&hostname[..clamped_len]) {
        Some(octets) => u32::from_le_bytes(octets),
        None => 0,
    }
}

/// Resolves a hostname to a packed little-endian IPv4 `u32`, ensuring DHCPv4 lease
/// acquisition on UDP port 68 has been attempted first.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn resolve_hostname_ipv4(hostname: &[u8], len: usize) -> u32 {
    let _dhcp_lease = ensure_dhcp_lease_configured();
    resolve_hostname(hostname, len)
}

/// Outcome of bounds-checked RFC 1035 DNS response packet parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsResponseOutcome {
    ResolvedIpv4(u32),
    FollowCname(usize),
    TxidMismatch,
    InvalidOrNoAnswer,
}

/// Decodes an RFC 1035 compressed or uncompressed domain name starting at `start_off`
/// (bounded within `limit_end` before the first pointer jump), enforcing `<= MAX_DNS_POINTER_HOPS`
/// (`16`) pointer hops and returning `(decoded_ascii, decoded_len, next_wire_offset)`.
pub fn decode_dns_name_bounded(
    dns_pkt: &[u8],
    start_off: usize,
    limit_end: usize,
) -> Option<([u8; 256], usize, usize)> {
    if start_off >= limit_end || limit_end > dns_pkt.len() {
        return None;
    }
    let mut name = [0u8; 256];
    let mut name_len = 0usize;
    let mut ptr = start_off;
    let mut cur_limit = limit_end;
    let mut next_after_field: Option<usize> = None;
    let mut pointer_hops = 0usize;
    let mut labels_seen = 0usize;

    loop {
        if ptr >= cur_limit || labels_seen > 128 {
            return None;
        }
        let lb = dns_pkt[ptr];
        if lb == 0 {
            let wire_end = match next_after_field {
                Some(end) => end,
                None => ptr + 1,
            };
            return Some((name, name_len, wire_end));
        }
        if (lb & 0xC0) == 0xC0 {
            if ptr + 1 >= cur_limit {
                return None;
            }
            pointer_hops += 1;
            if pointer_hops > MAX_DNS_POINTER_HOPS {
                return None;
            }
            let target_off = (((lb & 0x3F) as usize) << 8) | (dns_pkt[ptr + 1] as usize);
            if target_off < 12 || target_off >= dns_pkt.len() || target_off == ptr {
                return None;
            }
            if next_after_field.is_none() {
                next_after_field = Some(ptr + 2);
            }
            ptr = target_off;
            cur_limit = dns_pkt.len();
            continue;
        }
        if (lb & 0xC0) != 0 || (lb as usize) > MAX_DNS_LABEL_LEN {
            return None;
        }
        let label_len = lb as usize;
        let label_end = ptr.checked_add(1 + label_len)?;
        if label_end > cur_limit {
            return None;
        }
        let need_dot = usize::from(name_len > 0);
        if name_len + need_dot + label_len > MAX_DNS_QNAME_LEN {
            return None;
        }
        if need_dot == 1 {
            name[name_len] = b'.';
            name_len += 1;
        }
        name[name_len..name_len + label_len].copy_from_slice(&dns_pkt[ptr + 1..label_end]);
        name_len += label_len;
        ptr = label_end;
        labels_seen += 1;
    }
}

#[derive(Clone, Copy)]
struct ParsedAnswerRr {
    owner: [u8; 256],
    owner_len: usize,
    rr_type: u16,
    rr_class: u16,
    rr_ttl: u32,
    rdata_off: usize,
    rdata_end: usize,
}

fn collect_dns_answer_rrs(
    dns_pkt: &[u8],
    start_off: usize,
    ancount: usize,
) -> Option<([ParsedAnswerRr; 16], usize)> {
    let max_rrs = ancount.min(16);
    let mut rrs = [ParsedAnswerRr {
        owner: [0u8; 256],
        owner_len: 0,
        rr_type: 0,
        rr_class: 0,
        rr_ttl: 0,
        rdata_off: 0,
        rdata_end: 0,
    }; 16];
    let mut rr_count = 0usize;
    let mut r_off = start_off;
    for _ in 0..max_rrs {
        let (owner, owner_len, after_name) =
            decode_dns_name_bounded(dns_pkt, r_off, dns_pkt.len())?;
        let rdata_off = after_name.checked_add(10)?;
        if rdata_off > dns_pkt.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([dns_pkt[after_name], dns_pkt[after_name + 1]]);
        let rr_class = u16::from_be_bytes([dns_pkt[after_name + 2], dns_pkt[after_name + 3]]);
        let rr_ttl = u32::from_be_bytes([
            dns_pkt[after_name + 4],
            dns_pkt[after_name + 5],
            dns_pkt[after_name + 6],
            dns_pkt[after_name + 7],
        ]);
        let rdlength =
            u16::from_be_bytes([dns_pkt[after_name + 8], dns_pkt[after_name + 9]]) as usize;
        let rdata_end = rdata_off.checked_add(rdlength)?;
        if rdata_end > dns_pkt.len() {
            return None;
        }
        rrs[rr_count] = ParsedAnswerRr {
            owner,
            owner_len,
            rr_type,
            rr_class,
            rr_ttl,
            rdata_off,
            rdata_end,
        };
        rr_count += 1;
        r_off = rdata_end;
    }
    Some((rrs, rr_count))
}

fn resolve_verified_answer_chain(
    dns_pkt: &[u8],
    rrs: &[ParsedAnswerRr],
    qname_buf: [u8; 256],
    qname_len: usize,
    cname_out: &mut [u8; 256],
) -> (DnsResponseOutcome, u32) {
    let mut cur_target = qname_buf;
    let mut cur_len = qname_len;
    let mut followed_cname = false;
    let mut min_chain_ttl = u32::MAX;

    for _ in 0..=MAX_IN_PACKET_CNAME_STEPS {
        for rr in rrs {
            if rr.rr_type == 1
                && rr.rr_class == 1
                && rr.rdata_end - rr.rdata_off == 4
                && rr.owner[..rr.owner_len].eq_ignore_ascii_case(&cur_target[..cur_len])
            {
                let ip = pack_ipv4_le(
                    dns_pkt[rr.rdata_off],
                    dns_pkt[rr.rdata_off + 1],
                    dns_pkt[rr.rdata_off + 2],
                    dns_pkt[rr.rdata_off + 3],
                );
                let eff_ttl = min_chain_ttl.min(rr.rr_ttl);
                return (DnsResponseOutcome::ResolvedIpv4(ip), eff_ttl);
            }
        }
        let mut next_cname: Option<([u8; 256], usize, u32)> = None;
        for rr in rrs {
            if rr.rr_type == 5
                && rr.rr_class == 1
                && rr.rdata_end > rr.rdata_off
                && rr.owner[..rr.owner_len].eq_ignore_ascii_case(&cur_target[..cur_len])
            {
                let Some((cname_target, cname_len, wire_end)) =
                    decode_dns_name_bounded(dns_pkt, rr.rdata_off, rr.rdata_end)
                else {
                    return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
                };
                if cname_len == 0
                    || wire_end > rr.rdata_end
                    || cname_target[..cname_len].eq_ignore_ascii_case(&cur_target[..cur_len])
                {
                    return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
                }
                next_cname = Some((cname_target, cname_len, rr.rr_ttl));
                break;
            }
        }
        match next_cname {
            Some((next_buf, next_len, cname_ttl)) => {
                cur_target = next_buf;
                cur_len = next_len;
                min_chain_ttl = min_chain_ttl.min(cname_ttl);
                followed_cname = true;
            }
            None => break,
        }
    }

    if followed_cname {
        *cname_out = cur_target;
        return (DnsResponseOutcome::FollowCname(cur_len), min_chain_ttl);
    }
    (DnsResponseOutcome::InvalidOrNoAnswer, 0)
}

/// Bounds-checked RFC 1035 DNS wire response parser returning `(outcome, min_rr_ttl_secs)`.
pub fn parse_dns_response_for_query_with_ttl(
    dns_pkt: &[u8],
    expected_txid: u16,
    expected_qname: Option<&[u8]>,
    cname_out: &mut [u8; 256],
) -> (DnsResponseOutcome, u32) {
    if dns_pkt.len() < 12 {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    }
    let rx_txid = u16::from_be_bytes([dns_pkt[0], dns_pkt[1]]);
    if rx_txid != expected_txid {
        return (DnsResponseOutcome::TxidMismatch, 0);
    }
    let flags = u16::from_be_bytes([dns_pkt[2], dns_pkt[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    }
    let qdcount = u16::from_be_bytes([dns_pkt[4], dns_pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([dns_pkt[6], dns_pkt[7]]) as usize;
    if qdcount != 1 || ancount == 0 {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    }

    let Some((qname_buf, qname_len, after_qname)) =
        decode_dns_name_bounded(dns_pkt, 12, dns_pkt.len())
    else {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    };
    if qname_len == 0 || after_qname + 4 > dns_pkt.len() {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    }
    let qtype = u16::from_be_bytes([dns_pkt[after_qname], dns_pkt[after_qname + 1]]);
    let qclass = u16::from_be_bytes([dns_pkt[after_qname + 2], dns_pkt[after_qname + 3]]);
    if qtype != 1 || qclass != 1 {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    }
    if let Some(exp_q) = expected_qname {
        let norm_exp = strip_dns_trailing_dots(exp_q);
        if !qname_buf[..qname_len].eq_ignore_ascii_case(norm_exp) {
            return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
        }
    }

    let Some((rrs, rr_count)) = collect_dns_answer_rrs(dns_pkt, after_qname + 4, ancount) else {
        return (DnsResponseOutcome::InvalidOrNoAnswer, 0);
    };
    resolve_verified_answer_chain(dns_pkt, &rrs[..rr_count], qname_buf, qname_len, cname_out)
}

/// Bounds-checked RFC 1035 DNS wire response parser verifying `expected_txid`, `RCODE == 0`,
/// Question `QNAME` == `expected_qname` (when `Some`), and Answer RR owner `NAME`.
pub fn parse_dns_response_for_query(
    dns_pkt: &[u8],
    expected_txid: u16,
    expected_qname: Option<&[u8]>,
    cname_out: &mut [u8; 256],
) -> DnsResponseOutcome {
    parse_dns_response_for_query_with_ttl(dns_pkt, expected_txid, expected_qname, cname_out).0
}

/// Bounds-checked RFC 1035 DNS wire response parser validating Answer RR owner `NAME` against
/// the Question section `QNAME`.
pub fn parse_dns_response_packet(
    dns_pkt: &[u8],
    expected_txid: u16,
    cname_out: &mut [u8; 256],
) -> DnsResponseOutcome {
    parse_dns_response_for_query(dns_pkt, expected_txid, None, cname_out)
}

pub fn verify_and_parse_dns_udp_frame_with_ttl(
    eth_frame: &[u8],
    expected_dns_ip: [u8; 4],
    expected_local_ip: [u8; 4],
    expected_client_port: u16,
    expected_txid: u16,
    queried_domain: &[u8],
    cname_out: &mut [u8; 256],
) -> Option<(DnsResponseOutcome, u32)> {
    if eth_frame.len() < 14 + 20 + 8 + 12 {
        return None;
    }
    if eth_frame[12] != 0x08 || eth_frame[13] != 0x00 {
        return None;
    }
    let ip = &eth_frame[14..];
    let ip_ver = ip[0] >> 4;
    let ip_ihl = ((ip[0] & 0x0F) as usize) * 4;
    let ip_total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ip_ver != 4
        || ip_ihl < 20
        || ip[9] != 17
        || ip_total < ip_ihl + 8 + 12
        || 14usize.checked_add(ip_total)? > eth_frame.len()
    {
        return None;
    }
    let rx_ip_ck = u16::from_be_bytes([ip[10], ip[11]]);
    if rx_ip_ck != 0 && compute_ipv4_header_checksum_slice(&ip[..ip_ihl]) != rx_ip_ck {
        return None;
    }
    if ip[12..16] != expected_dns_ip || ip[16..20] != expected_local_ip {
        return None;
    }
    let udp = &ip[ip_ihl..ip_total];
    let udp_src = u16::from_be_bytes([udp[0], udp[1]]);
    let udp_dst = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_src != 53 || udp_dst != expected_client_port || udp_len < 8 + 12 || udp_len > udp.len() {
        return None;
    }
    let dns_payload = &udp[8..udp_len];
    if dns_payload.len() > MAX_DNS_WIRE_PKT_LEN {
        return None;
    }
    Some(parse_dns_response_for_query_with_ttl(
        dns_payload,
        expected_txid,
        Some(queried_domain),
        cname_out,
    ))
}

/// Validates an inbound Ethernet/IPv4/UDP DNS frame against `expected_dns_ip:53`,
/// `expected_local_ip:expected_client_port`, `14 + ip_total <= eth_frame.len()`, `expected_txid`,
/// and `queried_domain`, returning `None` if the frame is not a UDP packet from the DNS server.
pub fn verify_and_parse_dns_udp_frame(
    eth_frame: &[u8],
    expected_dns_ip: [u8; 4],
    expected_local_ip: [u8; 4],
    expected_client_port: u16,
    expected_txid: u16,
    queried_domain: &[u8],
    cname_out: &mut [u8; 256],
) -> Option<DnsResponseOutcome> {
    verify_and_parse_dns_udp_frame_with_ttl(
        eth_frame,
        expected_dns_ip,
        expected_local_ip,
        expected_client_port,
        expected_txid,
        queried_domain,
        cname_out,
    )
    .map(|(outcome, _)| outcome)
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
fn encode_dns_qname(hostname: &[u8], out: &mut [u8]) -> Option<usize> {
    let trimmed = match hostname.strip_suffix(b".") {
        Some(t) => t,
        None => hostname,
    };
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_QNAME_LEN {
        return None;
    }
    let mut pos = 0usize;
    for label in trimmed.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > MAX_DNS_LABEL_LEN
            || pos + 1 + label.len() + 1 > out.len()
        {
            return None;
        }
        out[pos] = label.len() as u8;
        out[pos + 1..pos + 1 + label.len()].copy_from_slice(label);
        pos += 1 + label.len();
    }
    out[pos] = 0;
    Some(pos + 1)
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) struct DnsUdpQueryCtx {
    pub(crate) pkt_base: usize,
    pub(crate) total_len: i64,
    pub(crate) expected_dns_ip: [u8; 4],
    pub(crate) expected_local_ip: [u8; 4],
    pub(crate) txid: u16,
    pub(crate) src_port: u16,
}

/// Bounded E1000 poll budget per DNS query (replaces legacy 500k spin + 10M PAUSE stalls
/// while preserving ample window for SLIRP `10.0.2.3:53` replies and a mid-window UDP retry).
#[cfg(all(
    test,
    not(all(not(test), feature = "servo_user", target_arch = "aarch64"))
))]
pub(crate) const DNS_MAX_POLL_ITERS: u64 = 16_384;
#[cfg(all(
    not(test),
    not(all(not(test), feature = "servo_user", target_arch = "aarch64"))
))]
pub(crate) const DNS_MAX_POLL_ITERS: u64 = 20_000_000_000;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const DNS_RETRY_POLL_ITER: u64 = DNS_MAX_POLL_ITERS / 2;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const DNS_POLL_YIELD_INTERVAL: u64 = 64;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const DNS_SCHED_YIELD_THRESHOLD: u64 = 512;
#[cfg(all(
    test,
    not(all(not(test), feature = "servo_user", target_arch = "aarch64"))
))]
const DNS_QUERY_TIMEOUT_NS: u128 = 250_000_000;
#[cfg(all(
    not(test),
    not(all(not(test), feature = "servo_user", target_arch = "aarch64"))
))]
const DNS_QUERY_TIMEOUT_NS: u128 = 3_000_000_000;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const DNS_ARP_SETTLE_YIELDS: u32 = 16;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) const MAX_DNS_ARP_RETRIES: u32 = 4;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const ETH_TYPE_ARP: u16 = 0x0806;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const ETH_TYPE_IPV4: u16 = 0x0800;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const IP_PROTO_UDP: u8 = 17;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
const MIN_DNS_ETH_LEN: usize = 14 + 20 + 8 + 12;

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
#[inline]
unsafe fn copy_kern_rx_frame(recv_base: usize, dst: &mut [u8]) {
    let src_ptr = super::kern_ptr_const(recv_base);
    core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), dst.len());
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn poll_dns_udp_response_with(
    ctx: &DnsUdpQueryCtx,
    queried_domain: &[u8],
    recv_fn: &mut impl FnMut(i64) -> i64,
    send_fn: &mut impl FnMut(i64, i64) -> i64,
    yield_fn: &mut impl FnMut(u32),
    cname_out: &mut [u8; 256],
) -> (DnsWireQueryStatus, Option<usize>) {
    let recv_buf: i64 = (NET_PKT_OUTBOUND + 1024) as i64;
    let recv_base = recv_buf as usize;
    let mut frame_copy = [0u8; MAX_ETH_FRAME_LEN];
    let start_ns = crate::pthread::read_clock_nanos(1);
    let mut deadline_ns = start_ns.saturating_add(DNS_QUERY_TIMEOUT_NS);
    let mut mid_retry_ns = start_ns.saturating_add(DNS_QUERY_TIMEOUT_NS / 2);
    let mut polls: u64 = 0;
    let mut arp_retries: u32 = 0;
    let mut sent_mid_retry = false;

    loop {
        let mb_len = take_dns_mailbox_frame(&mut frame_copy);
        if mb_len >= MIN_DNS_ETH_LEN {
            if let Some((outcome, ttl_secs)) = verify_and_parse_dns_udp_frame_with_ttl(
                &frame_copy[..mb_len],
                ctx.expected_dns_ip,
                ctx.expected_local_ip,
                ctx.src_port,
                ctx.txid,
                queried_domain,
                cname_out,
            ) {
                match outcome {
                    DnsResponseOutcome::ResolvedIpv4(ip) => {
                        return (DnsWireQueryStatus::Resolved { ip, ttl_secs }, None);
                    }
                    DnsResponseOutcome::FollowCname(cname_len) => {
                        return (DnsWireQueryStatus::TransportUnreachable, Some(cname_len));
                    }
                    DnsResponseOutcome::TxidMismatch => {}
                    DnsResponseOutcome::InvalidOrNoAnswer => {
                        return (DnsWireQueryStatus::NegativeAnswer, None);
                    }
                }
            }
        }

        let recv_len = recv_fn(recv_buf);
        if recv_len >= 14 {
            let pkt_len = (recv_len as usize).min(MAX_ETH_FRAME_LEN);
            let r_eth_type = ((kern_read_u8(recv_base + 12) as u16) << 8)
                | (kern_read_u8(recv_base + 13) as u16);
            if r_eth_type == ETH_TYPE_ARP {
                let arp_handled = {
                    let _scratch = lock_net_scratch_rx();
                    handle_arp_frame_checked(recv_base, pkt_len, NET_PKT_SCRATCH)
                };
                if arp_handled && arp_retries < MAX_DNS_ARP_RETRIES {
                    arp_retries += 1;
                    yield_fn(DNS_ARP_SETTLE_YIELDS);
                    if send_fn(ctx.pkt_base as i64, ctx.total_len) < 0 && crate::is_serial_verbose()
                    {
                        crate::serial_log(b"[DNS] ARP retry UDP transmit failed\r\n");
                    }
                    yield_fn(DNS_ARP_SETTLE_YIELDS);
                    let arp_now = crate::pthread::read_clock_nanos(1);
                    deadline_ns = arp_now.saturating_add(DNS_QUERY_TIMEOUT_NS);
                    mid_retry_ns = arp_now.saturating_add(DNS_QUERY_TIMEOUT_NS / 2);
                    polls = 0;
                    continue;
                }
            } else if r_eth_type == ETH_TYPE_IPV4
                && pkt_len >= MIN_DNS_ETH_LEN
                && kern_read_u8(recv_base + 14 + 9) == IP_PROTO_UDP
            {
                copy_kern_rx_frame(recv_base, &mut frame_copy[..pkt_len]);
                if let Some((outcome, ttl_secs)) = verify_and_parse_dns_udp_frame_with_ttl(
                    &frame_copy[..pkt_len],
                    ctx.expected_dns_ip,
                    ctx.expected_local_ip,
                    ctx.src_port,
                    ctx.txid,
                    queried_domain,
                    cname_out,
                ) {
                    match outcome {
                        DnsResponseOutcome::ResolvedIpv4(ip) => {
                            return (DnsWireQueryStatus::Resolved { ip, ttl_secs }, None);
                        }
                        DnsResponseOutcome::FollowCname(cname_len) => {
                            return (DnsWireQueryStatus::TransportUnreachable, Some(cname_len));
                        }
                        DnsResponseOutcome::TxidMismatch => {}
                        DnsResponseOutcome::InvalidOrNoAnswer => {
                            return (DnsWireQueryStatus::NegativeAnswer, None);
                        }
                    }
                } else {
                    let _scratch = lock_net_scratch_rx();
                    demux_or_count_non_target_frame(None, recv_base, pkt_len, NET_PKT_SCRATCH);
                }
            } else if r_eth_type == ETH_TYPE_IPV4 {
                let _scratch = lock_net_scratch_rx();
                demux_or_count_non_target_frame(None, recv_base, pkt_len, NET_PKT_SCRATCH);
            }
        }

        polls += 1;
        if !sent_mid_retry && polls == DNS_RETRY_POLL_ITER {
            sent_mid_retry = true;
            if send_fn(ctx.pkt_base as i64, ctx.total_len) < 0 && crate::is_serial_verbose() {
                crate::serial_log(b"[DNS] mid-window UDP retry transmit failed\r\n");
            }
        }
        if polls.is_multiple_of(DNS_POLL_YIELD_INTERVAL) {
            yield_fn(1);
            if polls >= DNS_SCHED_YIELD_THRESHOLD
                && crate::pthread::sched_yield() != 0
                && crate::is_serial_verbose()
            {
                crate::serial_log(b"[DNS] sched_yield failed during poll\r\n");
            }
            let now_ns = crate::pthread::read_clock_nanos(1);
            if !sent_mid_retry && now_ns >= mid_retry_ns {
                sent_mid_retry = true;
                if send_fn(ctx.pkt_base as i64, ctx.total_len) < 0 && crate::is_serial_verbose() {
                    crate::serial_log(b"[DNS] mid-window UDP retry transmit failed\r\n");
                }
            }
            if now_ns >= deadline_ns {
                return (DnsWireQueryStatus::TransportUnreachable, None);
            }
        }
        if polls >= DNS_MAX_POLL_ITERS {
            return (DnsWireQueryStatus::TransportUnreachable, None);
        }
    }
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
unsafe fn poll_dns_udp_response(
    ctx: &DnsUdpQueryCtx,
    queried_domain: &[u8],
    depth: u32,
) -> DnsWireQueryStatus {
    let mut cname_buf = [0u8; 256];
    arm_dns_rx_mailbox(ctx.expected_dns_ip, ctx.expected_local_ip, ctx.src_port);
    let mut recv_fn = |buf: i64| locked_e1000_recv(buf);
    let mut send_fn = |buf: i64, len: i64| e1000_send(buf, len);
    let mut yield_fn = |count: u32| {
        if count <= 1 {
            qemu_yield();
        } else {
            qemu_yield_many(count);
        }
    };
    let (status, follow_cname) = poll_dns_udp_response_with(
        ctx,
        queried_domain,
        &mut recv_fn,
        &mut send_fn,
        &mut yield_fn,
        &mut cname_buf,
    );
    disarm_dns_rx_mailbox();
    if let Some(cname_len) = follow_cname {
        return dns_query_resolve_detailed(&cname_buf, cname_len, depth + 1);
    }
    status
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
unsafe fn dns_query_resolve_detailed(
    hostname: &[u8],
    len: usize,
    depth: u32,
) -> DnsWireQueryStatus {
    if depth >= 5 || len == 0 || len > MAX_DNS_QNAME_LEN || len > hostname.len() {
        return DnsWireQueryStatus::NegativeAnswer;
    }

    let mut qname_buf = [0u8; 260];
    let Some(qname_len) = encode_dns_qname(&hostname[..len], &mut qname_buf) else {
        return DnsWireQueryStatus::NegativeAnswer;
    };

    let pkt_base = NET_PKT_OUTBOUND;
    let mut rng_bytes = [0u8; 2];
    crate::file_io::fill_prng_bytes(rng_bytes.as_mut_ptr(), rng_bytes.len());
    let txid = u16::from_le_bytes([rng_bytes[0], rng_bytes[1]]);

    let dns_start = pkt_base + 14 + 20 + 8;
    let mut off = dns_start;

    net_write_u16_be(off, txid);
    off += 2;
    net_write_u16_be(off, 0x0100);
    off += 2;
    net_write_u16_be(off, 1);
    off += 2;
    net_write_u16_be(off, 0);
    off += 2;
    net_write_u16_be(off, 0);
    off += 2;
    net_write_u16_be(off, 0);
    off += 2;

    for &b in &qname_buf[..qname_len] {
        kern_write_u8(off, b);
        off += 1;
    }
    net_write_u16_be(off, 1);
    off += 2;
    net_write_u16_be(off, 1);
    off += 2;

    let dns_len = off - dns_start;
    let udp_start = pkt_base + 14 + 20;
    let src_port: u16 = alloc_csprng_ephemeral_port();
    let udp_len = (8 + dns_len) as u16;
    net_write_u16_be(udp_start, src_port);
    net_write_u16_be(udp_start + 2, 53);
    net_write_u16_be(udp_start + 4, udp_len);
    net_write_u16_be(udp_start + 6, 0);

    let ip_start = pkt_base + 14;
    let ip_total = 20 + udp_len;
    kern_write_u8(ip_start, 0x45);
    kern_write_u8(ip_start + 1, 0x00);
    net_write_u16_be(ip_start + 2, ip_total);
    net_write_u16_be(ip_start + 4, txid);
    net_write_u16_be(ip_start + 6, 0x4000);
    kern_write_u8(ip_start + 8, 64);
    kern_write_u8(ip_start + 9, 17);
    net_write_u16_be(ip_start + 10, 0);
    let (src_ip, dns_ip) = match active_dhcp_lease() {
        Some(lease) if lease.dns_server != [0, 0, 0, 0] => (lease.yiaddr, lease.dns_server),
        _ => (OUR_IP, DNS_SERVER_IP),
    };
    for (i, &b) in src_ip.iter().enumerate() {
        kern_write_u8(ip_start + 12 + i, b);
    }
    for (i, &b) in dns_ip.iter().enumerate() {
        kern_write_u8(ip_start + 16 + i, b);
    }
    let ip_cksum = ip_checksum(ip_start, 20);
    net_write_u16_be(ip_start + 10, ip_cksum);

    for (i, &b) in GATEWAY_MAC.iter().enumerate() {
        kern_write_u8(pkt_base + i, b);
    }
    for (i, &b) in OUR_MAC.iter().enumerate() {
        kern_write_u8(pkt_base + 6 + i, b);
    }
    kern_write_u8(pkt_base + 12, 0x08);
    kern_write_u8(pkt_base + 13, 0x00);

    let total_len = (14 + ip_total as usize) as i64;
    e1000_send(pkt_base as i64, total_len);
    let qctx = DnsUdpQueryCtx {
        pkt_base,
        total_len,
        expected_dns_ip: dns_ip,
        expected_local_ip: src_ip,
        txid,
        src_port,
    };
    poll_dns_udp_response(&qctx, &hostname[..len], depth)
}

pub(crate) unsafe fn ip_checksum(addr: usize, len: usize) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < len {
        let hi = kern_read_u8(addr + i) as u32;
        let lo = if i + 1 < len {
            kern_read_u8(addr + i + 1) as u32
        } else {
            0
        };
        sum += (hi << 8) | lo;
        i += 2;
    }
    while sum > 0xFFFF {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    !sum as u16
}

pub(crate) fn parse_ipv4(buf: &[u8], len: usize) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut octet_idx = 0usize;
    let mut current: u16 = 0;
    let mut has_digit = false;

    for &ch in &buf[..len.min(buf.len())] {
        if ch == 0 {
            break;
        }
        if ch == b'.' {
            if !has_digit || octet_idx >= 3 || current > 255 {
                return None;
            }
            octets[octet_idx] = current as u8;
            octet_idx += 1;
            current = 0;
            has_digit = false;
        } else if ch.is_ascii_digit() {
            current = current
                .saturating_mul(10)
                .saturating_add((ch - b'0') as u16);
            has_digit = true;
        } else {
            return None;
        }
    }

    if !has_digit || octet_idx != 3 || current > 255 {
        return None;
    }
    octets[3] = current as u8;
    Some(pack_ipv4_le(octets[0], octets[1], octets[2], octets[3]))
}
