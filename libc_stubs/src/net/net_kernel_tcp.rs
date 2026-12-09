//! Kernel TCP send/recv/poll/close engine over E1000 DMA and `MEM_SOCKET_TABLE`.

use super::*;

unsafe fn write_intercepted_rx_response(idx: usize, status_prefix: &[u8], body: &[u8]) {
    let _rx = E1000RxLockGuard::acquire();
    let mut h_idx = 0usize;
    SOCKET_RX_BUFS[idx][h_idx..h_idx + status_prefix.len()].copy_from_slice(status_prefix);
    h_idx += status_prefix.len();
    let mut nbuf = [0u8; 10];
    let cl_s = crate::format_u32(body.len() as u32, &mut nbuf);
    SOCKET_RX_BUFS[idx][h_idx..h_idx + cl_s.len()].copy_from_slice(cl_s);
    h_idx += cl_s.len();
    let suffix = b"\r\nConnection: close\r\n\r\n";
    SOCKET_RX_BUFS[idx][h_idx..h_idx + suffix.len()].copy_from_slice(suffix);
    h_idx += suffix.len();
    let max_body = body
        .len()
        .min(KERN_SOCKET_RX_BUF_SIZE.saturating_sub(h_idx));
    SOCKET_RX_BUFS[idx][h_idx..h_idx + max_body].copy_from_slice(&body[..max_body]);
    SOCKET_RX_HEADS[idx] = 0;
    SOCKET_RX_LENS[idx] = h_idx + max_body;
    kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, SOCKET_RX_LENS[idx] as u32);
    SOCKET_FIN_RECEIVED[idx] = true;
}

fn split_request_target_host_and_path(raw_target: &[u8]) -> (Option<&[u8]>, &[u8]) {
    let skip = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") {
        Some(8usize)
    } else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case(b"http://") {
        Some(7usize)
    } else {
        None
    };
    let Some(host_start) = skip else {
        return (None, raw_target);
    };
    let rest = &raw_target[host_start..];
    let path_off = match rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
        Some(pos) => pos,
        None => rest.len(),
    };
    let auth = &rest[..path_off];
    let host_only = if auth.starts_with(b"[") {
        match auth.iter().position(|&b| b == b']') {
            Some(c) => &auth[..=c],
            None => auth,
        }
    } else {
        match auth.iter().position(|&b| b == b':') {
            Some(c) => &auth[..c],
            None => auth,
        }
    };
    let path_part = if path_off < rest.len() {
        &rest[path_off..]
    } else {
        b"/"
    };
    (Some(host_only), path_part)
}

const HTTP_403_PREFIX: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ";
const HTTP_200_JSON_PREFIX: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ";
const HTTP_FORBIDDEN_BODY: &[u8] = b"{\"error\":\"forbidden\"}";
const MAX_HTTP_METHOD_BYTES: usize = 16;

enum HttpInterceptAction {
    /// Leading bytes buffered; wait for more `send()` data before transmitting or dispatching.
    Buffered,
    /// Intercepted and populated `SOCKET_RX_BUFS[idx]` (200 or 403); never transmit to wire.
    Responded,
    /// Confirmed non-intercepted stream; transmit `prefix_len` bytes of `SOCKET_HTTP_HDR_BUFS[idx]`
    /// followed by the caller's current `req_slice`.
    Forward { prefix_len: usize },
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum RequestLineScan<'a> {
    NotHttp,
    NeedMore,
    Complete {
        method: &'a [u8],
        raw_target: &'a [u8],
    },
}

fn scan_leading_http_request_line(buf: &[u8]) -> RequestLineScan<'_> {
    if buf.is_empty() {
        return RequestLineScan::NeedMore;
    }
    let Some(sp1) = buf.iter().position(|&b| b == b' ') else {
        if buf.len() > MAX_HTTP_METHOD_BYTES || !buf.iter().all(|&b| b.is_ascii_alphabetic()) {
            return RequestLineScan::NotHttp;
        }
        return RequestLineScan::NeedMore;
    };
    let method = &buf[..sp1];
    if method.is_empty()
        || method.len() > MAX_HTTP_METHOD_BYTES
        || !method.iter().all(|&b| b.is_ascii_alphabetic())
    {
        return RequestLineScan::NotHttp;
    }
    let after_method = &buf[sp1 + 1..];
    if after_method.is_empty() {
        return RequestLineScan::NeedMore;
    }
    if let Some(delim) = after_method
        .iter()
        .position(|&b| matches!(b, b' ' | b'\r' | b'\n'))
    {
        let raw_target = &after_method[..delim];
        if raw_target.is_empty() {
            return RequestLineScan::NotHttp;
        }
        return RequestLineScan::Complete { method, raw_target };
    }
    if after_method.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return RequestLineScan::NotHttp;
    }
    RequestLineScan::NeedMore
}

fn has_pipelined_kernel_api_request(buf: &[u8], first_hdr_end: usize) -> bool {
    if first_hdr_end >= buf.len() {
        return false;
    }
    let tail = &buf[first_hdr_end..];
    if let RequestLineScan::Complete { raw_target, .. } = scan_leading_http_request_line(tail) {
        let (_, path) = split_request_target_host_and_path(raw_target);
        return is_kernel_api_endpoint_path(path);
    }
    false
}

unsafe fn deny_intercepted_socket(idx: usize) -> HttpInterceptAction {
    SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_BLOCKED;
    SOCKET_HTTP_HDR_LENS[idx] = 0;
    write_intercepted_rx_response(idx, HTTP_403_PREFIX, HTTP_FORBIDDEN_BODY);
    HttpInterceptAction::Responded
}

/// If the caller starts `recv()`/`poll()` while a partial leading HTTP request is still buffered
/// without `\r\n\r\n`, fail closed with `403 Forbidden` so partial `/api/` sends never hang or leak.
unsafe fn finalize_incomplete_http_preface_on_recv(idx: usize) {
    if SOCKET_HTTP_INSPECT_STATE[idx] == HTTP_INSPECT_PENDING && SOCKET_HTTP_HDR_LENS[idx] > 0 {
        let action = deny_intercepted_socket(idx);
        debug_assert!(matches!(action, HttpInterceptAction::Responded));
    }
}

unsafe fn evaluate_local_kernel_api_send(idx: usize, req_slice: &[u8]) -> HttpInterceptAction {
    match SOCKET_HTTP_INSPECT_STATE[idx] {
        HTTP_INSPECT_PASSTHROUGH => return HttpInterceptAction::Forward { prefix_len: 0 },
        HTTP_INSPECT_BLOCKED => return HttpInterceptAction::Responded,
        _ => {}
    }

    let prev_len = SOCKET_HTTP_HDR_LENS[idx];
    if prev_len == 0 && !req_slice[0].is_ascii_alphabetic() {
        SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_PASSTHROUGH;
        return HttpInterceptAction::Forward { prefix_len: 0 };
    }

    let avail = HTTP_INTERCEPT_BUF_CAP.saturating_sub(prev_len);
    let copy_n = req_slice.len().min(avail);
    let overflowed = copy_n < req_slice.len();
    if copy_n > 0 {
        SOCKET_HTTP_HDR_BUFS[idx][prev_len..prev_len + copy_n]
            .copy_from_slice(&req_slice[..copy_n]);
    }
    let total_len = prev_len + copy_n;
    let combined = &SOCKET_HTTP_HDR_BUFS[idx][..total_len];

    let (method, raw_target) = match scan_leading_http_request_line(combined) {
        RequestLineScan::NotHttp => {
            SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_PASSTHROUGH;
            SOCKET_HTTP_HDR_LENS[idx] = 0;
            return HttpInterceptAction::Forward {
                prefix_len: prev_len,
            };
        }
        RequestLineScan::NeedMore => {
            if overflowed || total_len >= HTTP_INTERCEPT_BUF_CAP {
                return deny_intercepted_socket(idx);
            }
            SOCKET_HTTP_HDR_LENS[idx] = total_len;
            return HttpInterceptAction::Buffered;
        }
        RequestLineScan::Complete { method, raw_target } => (method, raw_target),
    };

    let (abs_host, target_path) = split_request_target_host_and_path(raw_target);
    if !is_kernel_api_endpoint_path(target_path) {
        if let Some(hdr_end) = find_http_header_end(combined) {
            if has_pipelined_kernel_api_request(combined, hdr_end) {
                return deny_intercepted_socket(idx);
            }
        }
        SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_PASSTHROUGH;
        SOCKET_HTTP_HDR_LENS[idx] = 0;
        return HttpInterceptAction::Forward {
            prefix_len: prev_len,
        };
    }

    let Some(hdr_end) = find_http_header_end(combined) else {
        if overflowed || total_len >= HTTP_INTERCEPT_BUF_CAP {
            return deny_intercepted_socket(idx);
        }
        SOCKET_HTTP_HDR_LENS[idx] = total_len;
        return HttpInterceptAction::Buffered;
    };

    let abs_host_ok = abs_host.is_none_or(is_local_kernel_api_host);
    if !abs_host_ok
        || !is_local_kernel_peer_ip(SOCKET_PEER_IPS[idx])
        || !raw_http_request_allows_kernel_api(method, target_path, &combined[..hdr_end])
    {
        return deny_intercepted_socket(idx);
    }

    if is_canonical_apps_api_path(target_path) {
        SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_PASSTHROUGH;
        SOCKET_HTTP_HDR_LENS[idx] = 0;
        return HttpInterceptAction::Forward {
            prefix_len: prev_len,
        };
    }

    let mut json_buf = [0u8; 4096];
    if let Some(json_len) = crate::kernel_proc::handle_kernel_api_path(target_path, &mut json_buf) {
        SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_BLOCKED;
        SOCKET_HTTP_HDR_LENS[idx] = 0;
        write_intercepted_rx_response(idx, HTTP_200_JSON_PREFIX, &json_buf[..json_len]);
        HttpInterceptAction::Responded
    } else {
        deny_intercepted_socket(idx)
    }
}

unsafe fn transmit_tcp_wire_bytes(
    idx: usize,
    data: *const u8,
    data_len: usize,
    is_nonblock: bool,
) -> Result<usize, isize> {
    if data_len == 0 {
        return Ok(0);
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
    let mut cur_seq = kern_read_u32(conn_base + 4);
    let peer_port = kern_read_u32(conn_base + 12) as i64;
    let our_port = kern_read_u32(sk_base + 8) as i64;
    let pkt_hdr = (MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE) as i64;
    let mut send_scratch_buf = [0u8; 2048];
    let send_scratch = send_scratch_buf.as_ptr() as usize;
    #[cfg(test)]
    let retransmit_limits: [u64; 4] = [200_000, 600_000, 1_800_000, 5_400_000];
    #[cfg(not(test))]
    let retransmit_limits: [u64; 4] = [10_000_000_000; 4];

    let mut sent_total = 0usize;
    while sent_total < data_len {
        let seg_len = (data_len - sent_total).min(1400);
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(
                data.add(sent_total),
                send_scratch_buf.as_mut_ptr(),
                seg_len,
            );
        }
        let target_ack = cur_seq.wrapping_add(seg_len as u32);
        let peer_seq = kern_read_u32(conn_base + 8) as i64;

        let mut acked = false;
        for (attempt, &limit) in retransmit_limits.iter().enumerate() {
            if attempt > 0 {
                crate::serial_write(b"[NET] kernel_tcp_send: retransmit attempt ");
                let mut abuf = [0u8; 10];
                crate::serial_write(crate::format_u32((attempt + 1) as u32, &mut abuf));
                crate::serial_write(b"\r\n");
            }

            E1000_TX_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            E1000_TX_BYTES.fetch_add((seg_len + 54) as u64, core::sync::atomic::Ordering::Relaxed);
            tcp_send_response(
                pkt_hdr,
                our_port,
                peer_port,
                cur_seq as i64,
                peer_seq,
                0x18,
                send_scratch as i64,
                seg_len as i64,
            );

            if poll_tcp_send_ack_once(idx, our_port, peer_port, target_ack, limit) {
                acked = true;
                break;
            }
            if is_nonblock && attempt == 0 {
                if sent_total > 0 {
                    return Ok(sent_total);
                }
                return Err(-(EAGAIN as isize));
            }
        }
        if !acked {
            crate::serial_log(b"[NET] kernel_tcp_send: retransmit timeout\r\n");
            return if sent_total > 0 {
                Ok(sent_total)
            } else {
                Err(-(ETIMEDOUT as isize))
            };
        }

        cur_seq = target_ack;
        kern_write_u32(conn_base + 4, cur_seq);
        sent_total += seg_len;
    }
    Ok(sent_total)
}

/// RFC 1982 serial-number comparison: returns `true` iff cumulative `server_ack >= target_ack`
/// modulo `2^32` (so pipelined/coalesced ACKs advance immediately without spurious spin waits).
#[inline]
pub(crate) const fn tcp_ack_covers_target(server_ack: u32, target_ack: u32) -> bool {
    (server_ack.wrapping_sub(target_ack) as i32) >= 0
}

#[cfg(not(test))]
const TCP_SEND_ACK_TIMEOUT_NS: u128 = 2_000_000_000;
#[cfg(not(test))]
const TCP_RECV_TIMEOUT_NS: u128 = 6_000_000_000;

unsafe fn poll_tcp_send_ack_once(
    idx: usize,
    our_port: i64,
    peer_port: i64,
    target_ack: u32,
    limit: u64,
) -> bool {
    let pkt_buf: i64 = NET_PKT_SCRATCH as i64;
    let mut polls: u64 = 0;
    #[cfg(not(test))]
    let deadline_ns = crate::pthread::read_clock_nanos(1).saturating_add(TCP_SEND_ACK_TIMEOUT_NS);
    while polls < limit {
        {
            let _rx = E1000RxLockGuard::acquire();
            if SOCKET_RST_RECEIVED[idx] {
                return false;
            }
            if SOCKET_HAS_RX_ACK[idx] && tcp_ack_covers_target(SOCKET_LAST_RX_ACK[idx], target_ack)
            {
                SOCKET_HAS_RX_ACK[idx] = false;
                return true;
            }
        }
        if polls.is_multiple_of(50) && polls > 0 {
            qemu_yield();
            #[cfg(not(test))]
            if crate::pthread::read_clock_nanos(1) >= deadline_ns {
                return false;
            }
        }
        let mut ack_matched = false;
        let mut rst_seen = false;
        {
            let _scratch = lock_net_scratch_rx();
            let recv_len = locked_e1000_recv(pkt_buf);
            if recv_len >= 14 {
                let pkt_len = recv_len as usize;
                let eth_type_hi = kern_read_u8(pkt_buf as usize + 12);
                let eth_type_lo = kern_read_u8(pkt_buf as usize + 13);
                if eth_type_hi == 0x08 && eth_type_lo == 0x06 {
                    handle_arp_or_count(pkt_buf as usize, pkt_len, NET_PKT_ARP_REPLY);
                } else if eth_type_hi == 0x08 && eth_type_lo == 0x00 && pkt_len >= 14 + 20 + 20 {
                    let ip_start = pkt_buf as usize + 14;
                    let ip_ihl = (kern_read_u8(ip_start) & 0x0F) as usize * 4;
                    if kern_read_u8(ip_start + 9) == 6
                        && ip_ihl >= 20
                        && 14 + ip_ihl + 20 <= pkt_len
                    {
                        let ip_src = [
                            kern_read_u8(ip_start + 12),
                            kern_read_u8(ip_start + 13),
                            kern_read_u8(ip_start + 14),
                            kern_read_u8(ip_start + 15),
                        ];
                        let peer_ip = SOCKET_PEER_IPS[idx];
                        let tcp_start = ip_start + ip_ihl;
                        let tcp_src = ((kern_read_u8(tcp_start) as u16) << 8)
                            | (kern_read_u8(tcp_start + 1) as u16);
                        let tcp_dst = ((kern_read_u8(tcp_start + 2) as u16) << 8)
                            | (kern_read_u8(tcp_start + 3) as u16);
                        if tcp_src == peer_port as u16
                            && tcp_dst == our_port as u16
                            && (peer_ip == [0, 0, 0, 0] || ip_src == peer_ip)
                        {
                            let flags = kern_read_u8(tcp_start + 13);
                            let server_ack = ((kern_read_u8(tcp_start + 8) as u32) << 24)
                                | ((kern_read_u8(tcp_start + 9) as u32) << 16)
                                | ((kern_read_u8(tcp_start + 10) as u32) << 8)
                                | (kern_read_u8(tcp_start + 11) as u32);
                            let buffered_ok = {
                                let _rx = E1000RxLockGuard::acquire();
                                let ok = match kernel_buffer_inbound_tcp_opts(
                                    idx, pkt_len, ip_start, ip_ihl, tcp_start, true,
                                ) {
                                    Ok(_need_ack) => true,
                                    Err(_rejected) => {
                                        record_dropped_inbound_tcp_seg();
                                        false
                                    }
                                };
                                rst_seen = SOCKET_RST_RECEIVED[idx];
                                ok
                            };
                            if !rst_seen
                                && buffered_ok
                                && (flags & TCP_FLAG_ACK != 0)
                                && tcp_ack_covers_target(server_ack, target_ack)
                            {
                                ack_matched = true;
                            }
                        } else {
                            demux_or_count_non_target_frame(
                                Some(idx),
                                pkt_buf as usize,
                                pkt_len,
                                NET_PKT_ARP_REPLY,
                            );
                        }
                    } else {
                        demux_or_count_non_target_frame(
                            Some(idx),
                            pkt_buf as usize,
                            pkt_len,
                            NET_PKT_ARP_REPLY,
                        );
                    }
                }
            }
        }
        if rst_seen {
            return false;
        }
        if ack_matched {
            poll_inbound_tcp_burst_with(
                TcpBurstPollParams {
                    idx,
                    pkt_buf,
                    our_port: our_port as u16,
                    need_ack: false,
                    max_empty_yields: 0,
                },
                &mut |b| locked_e1000_recv(b),
                &mut || {},
                &mut |i| kernel_send_tcp_ack(i),
            );
            return true;
        }
        polls += 1;
    }
    false
}

/// Send data on a kernel TCP socket.
/// Returns bytes sent on success, negative on error.
pub(crate) unsafe fn kernel_tcp_send(fd: i32, buf: *const u8, len: usize) -> isize {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return -9;
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    if !matches!(
        kern_read_u32(sk_base),
        SOCK_STATE_ESTABLISHED | SOCK_STATE_CLOSE_WAIT
    ) {
        crate::serial_log(b"[NET] kernel_tcp_send: not connected\r\n");
        return -107;
    }
    if len == 0 {
        return 0;
    }
    if !crate::process::access_ok_read(buf as u64, len as u64) {
        return -(EFAULT as isize);
    }

    let prefix_len = if SOCKET_HTTP_INSPECT_STATE[idx] == HTTP_INSPECT_PASSTHROUGH {
        0
    } else {
        let inspect_len = len.min(HTTP_INTERCEPT_BUF_CAP + 1);
        let mut inspect_buf = [0u8; HTTP_INTERCEPT_BUF_CAP + 1];
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(buf, inspect_buf.as_mut_ptr(), inspect_len);
        }
        match evaluate_local_kernel_api_send(idx, &inspect_buf[..inspect_len]) {
            HttpInterceptAction::Buffered | HttpInterceptAction::Responded => return len as isize,
            HttpInterceptAction::Forward { prefix_len } => prefix_len,
        }
    };

    let is_nonblock = SOCKET_NONBLOCKING[idx];
    if prefix_len > 0 {
        let mut flushed_prefix = [0u8; HTTP_INTERCEPT_BUF_CAP];
        flushed_prefix[..prefix_len].copy_from_slice(&SOCKET_HTTP_HDR_BUFS[idx][..prefix_len]);
        match transmit_tcp_wire_bytes(idx, flushed_prefix.as_ptr(), prefix_len, is_nonblock) {
            Ok(n) if n == prefix_len => {}
            Ok(_) => return -(ETIMEDOUT as isize),
            Err(err) => return err,
        }
    }

    let sent_total = match transmit_tcp_wire_bytes(idx, buf, len, is_nonblock) {
        Ok(n) => n,
        Err(err) => return err,
    };

    if crate::is_serial_verbose() {
        crate::serial_write(b"[NET] kernel_tcp_send: sent ");
        let mut nbuf = [0u8; 10];
        crate::serial_write(crate::format_u32(sent_total as u32, &mut nbuf));
        crate::serial_write(b" bytes\r\n");
    }

    sent_total as isize
}

/// Drain up to `max_len` bytes from `SOCKET_RX_BUFS[idx]` into `buf` under `E1000_RX_LOCK`.
pub(crate) unsafe fn drain_socket_rx_buf(idx: usize, buf: *mut u8, max_len: usize) -> usize {
    match drain_socket_rx_or_status(idx, buf, max_len, false) {
        RxDrainOutcome::Bytes(n) => n,
        RxDrainOutcome::FinEof | RxDrainOutcome::RstErr | RxDrainOutcome::Empty => 0,
    }
}

/// Maximum back-to-back TCP segments drained per receive burst (covers full 64 KiB window).
const TCP_RX_BURST_MAX_SEGMENTS: u32 = 48;
/// Single E1000 MMIO grace re-poll so split SLIRP writes (headers + JSONP/subresource body + FIN)
/// coalesce into one burst and one cumulative ACK before yielding to the cooperative scheduler.
const TCP_RX_BURST_GRACE_YIELDS: u32 = 1;
const TCP_FRAME_MIN_FREE_BYTES: usize = 1500;
const TCP_HAS_DATA_MAX_POLLS: u32 = 32;
const TCP_HAS_DATA_YIELD_INTERVAL: u32 = 16;

pub(crate) struct TcpBurstPollParams {
    pub(crate) idx: usize,
    pub(crate) pkt_buf: i64,
    pub(crate) our_port: u16,
    pub(crate) need_ack: bool,
    pub(crate) max_empty_yields: u32,
}

pub(crate) unsafe fn poll_inbound_tcp_burst_with(
    params: TcpBurstPollParams,
    recv_fn: &mut impl FnMut(i64) -> i64,
    yield_fn: &mut impl FnMut(),
    ack_fn: &mut impl FnMut(usize),
) {
    let TcpBurstPollParams {
        idx,
        pkt_buf,
        our_port,
        mut need_ack,
        max_empty_yields,
    } = params;
    let mut drained_segs: u32 = 0;
    let mut empty_yields: u32 = 0;
    while drained_segs < TCP_RX_BURST_MAX_SEGMENTS {
        let stop_burst = {
            let _rx = E1000RxLockGuard::acquire();
            let unread = SOCKET_RX_LENS[idx].saturating_sub(SOCKET_RX_HEADS[idx]);
            unread + TCP_FRAME_MIN_FREE_BYTES > KERN_SOCKET_RX_BUF_SIZE || SOCKET_FIN_RECEIVED[idx]
        };
        if stop_burst {
            break;
        }
        let got_frame = {
            let _scratch = lock_net_scratch_rx();
            let next_len = recv_fn(pkt_buf);
            if next_len < 14 {
                false
            } else {
                let pkt_len = next_len as usize;
                let eh = kern_read_u8(pkt_buf as usize + 12);
                let el = kern_read_u8(pkt_buf as usize + 13);
                if eh == 0x08 && el == 0x06 {
                    handle_arp_or_count(pkt_buf as usize, pkt_len, NET_PKT_ARP_REPLY);
                } else if eh == 0x08
                    && el == 0x00
                    && pkt_len >= 14 + 20 + 20
                    && kern_read_u8(pkt_buf as usize + 23) == 6
                {
                    let nip = pkt_buf as usize + 14;
                    let nihl = (kern_read_u8(nip) & 0x0F) as usize * 4;
                    if nihl >= 20 && 14 + nihl + 20 <= pkt_len {
                        let ntcp = nip + nihl;
                        let ndst = ((kern_read_u8(ntcp + 2) as u16) << 8)
                            | (kern_read_u8(ntcp + 3) as u16);
                        if ndst == our_port {
                            let _rx = E1000RxLockGuard::acquire();
                            match kernel_buffer_inbound_tcp_opts(
                                idx, pkt_len, nip, nihl, ntcp, false,
                            ) {
                                Ok(adv) => need_ack |= adv,
                                Err(_rejected) => record_dropped_inbound_tcp_seg(),
                            }
                        } else {
                            demux_or_count_non_target_frame(
                                Some(idx),
                                pkt_buf as usize,
                                pkt_len,
                                NET_PKT_ARP_REPLY,
                            );
                        }
                    }
                } else {
                    demux_or_count_non_target_frame(
                        Some(idx),
                        pkt_buf as usize,
                        pkt_len,
                        NET_PKT_ARP_REPLY,
                    );
                }
                true
            }
        };
        if !got_frame {
            if empty_yields < max_empty_yields {
                empty_yields += 1;
                yield_fn();
                continue;
            }
            break;
        }
        empty_yields = 0;
        drained_segs += 1;
    }
    if need_ack {
        ack_fn(idx);
    }
}

unsafe fn poll_inbound_tcp_burst(idx: usize, pkt_buf: i64, our_port: u16, need_ack: bool) {
    poll_inbound_tcp_burst_with(
        TcpBurstPollParams {
            idx,
            pkt_buf,
            our_port,
            need_ack,
            max_empty_yields: TCP_RX_BURST_GRACE_YIELDS,
        },
        &mut |b| locked_e1000_recv(b),
        &mut || qemu_yield(),
        &mut |i| kernel_send_tcp_ack(i),
    );
}

/// Receive data from a kernel TCP socket.
pub(crate) unsafe fn kernel_tcp_recv(fd: i32, buf: *mut u8, max_len: usize) -> isize {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return -9;
    }
    if max_len == 0 {
        return 0;
    }
    if !crate::process::access_ok_write(buf as u64, max_len as u64) {
        return -(EFAULT as isize);
    }

    finalize_incomplete_http_preface_on_recv(idx);
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    match drain_socket_rx_or_status(idx, buf, max_len, true) {
        RxDrainOutcome::Bytes(n) => return n as isize,
        RxDrainOutcome::FinEof => {
            if kern_read_u32(sk_base) != SOCK_STATE_CLOSE_WAIT {
                crate::serial_log(b"[NET] kernel_tcp_recv: deferred FIN -> CLOSE_WAIT EOF\r\n");
                kern_write_u32(sk_base, SOCK_STATE_CLOSE_WAIT);
            }
            return 0;
        }
        RxDrainOutcome::RstErr => {
            if kern_read_u32(sk_base) == SOCK_STATE_CLOSE_WAIT {
                return 0;
            }
            return -(ECONNRESET as isize);
        }
        RxDrainOutcome::Empty => {}
    }

    let state = kern_read_u32(sk_base);
    if state == SOCK_STATE_CLOSE_WAIT {
        return 0;
    }

    if state == SOCK_STATE_BOUND
        || state == SOCK_STATE_CREATED
        || (SOCKET_NONBLOCKING[idx] && state != SOCK_STATE_ESTABLISHED)
    {
        if state == SOCK_STATE_BOUND {
            let pkt_buf: i64 = NET_PKT_SCRATCH as i64;
            let tries = if SOCKET_NONBLOCKING[idx] {
                1
            } else {
                TCP_HAS_DATA_MAX_POLLS
            };
            for _ in 0..tries {
                let had_pkt = {
                    let _scratch = lock_net_scratch_rx();
                    let rlen = locked_e1000_recv(pkt_buf);
                    if rlen >= 14 {
                        demux_or_count_non_target_frame(
                            None,
                            pkt_buf as usize,
                            rlen as usize,
                            NET_PKT_ARP_REPLY,
                        );
                        true
                    } else {
                        false
                    }
                };
                if had_pkt {
                    let got = drain_socket_rx_buf(idx, buf, max_len);
                    if got > 0 {
                        return got as isize;
                    }
                }
            }
        }
        return -(EAGAIN as isize);
    }
    if state != SOCK_STATE_ESTABLISHED {
        crate::serial_log(b"[NET] kernel_tcp_recv: not connected\r\n");
        return -107;
    }

    let pkt_buf: i64 = NET_PKT_SCRATCH as i64;
    let our_port = kern_read_u32(sk_base + 8) as u16;
    let mut polls: u64 = 0;
    #[cfg(not(test))]
    let deadline_ns = crate::pthread::read_clock_nanos(1).saturating_add(TCP_RECV_TIMEOUT_NS);

    loop {
        // Atomically return buffered data OR RST/FIN under one E1000RxLockGuard (zero FIN truncation TOCTOU).
        match drain_socket_rx_or_status(idx, buf, max_len, false) {
            RxDrainOutcome::Bytes(n) => return n as isize,
            RxDrainOutcome::RstErr => return -(ECONNRESET as isize),
            RxDrainOutcome::FinEof => {
                kern_write_u32(sk_base, SOCK_STATE_CLOSE_WAIT);
                return 0;
            }
            RxDrainOutcome::Empty => {}
        }
        if polls.is_multiple_of(64) && polls > 0 {
            qemu_yield();
            if polls >= 2048 && crate::pthread::sched_yield() != 0 && crate::is_serial_verbose() {
                crate::serial_log(b"[NET] sched_yield failed during TCP recv\r\n");
            }
            #[cfg(not(test))]
            if crate::pthread::read_clock_nanos(1) >= deadline_ns {
                crate::serial_log(b"[NET] kernel_tcp_recv: timeout\r\n");
                return -110;
            }
        }
        let mut target_need_ack: Option<bool> = None;
        let mut was_arp = false;
        let mut drop_continue = false;
        {
            let _scratch = lock_net_scratch_rx();
            let recv_len = locked_e1000_recv(pkt_buf);
            if recv_len >= 14 {
                let pkt_len = recv_len as usize;
                let eth_type_hi = kern_read_u8(pkt_buf as usize + 12);
                let eth_type_lo = kern_read_u8(pkt_buf as usize + 13);
                if eth_type_hi == 0x08 && eth_type_lo == 0x06 {
                    handle_arp_or_count(pkt_buf as usize, pkt_len, NET_PKT_ARP_REPLY);
                    was_arp = true;
                } else if eth_type_hi == 0x08 && eth_type_lo == 0x00 && pkt_len >= 14 + 20 + 20 {
                    let ip_start = pkt_buf as usize + 14;
                    let ip_ihl = (kern_read_u8(ip_start) & 0x0F) as usize * 4;
                    if kern_read_u8(ip_start + 9) == 6
                        && ip_ihl >= 20
                        && 14 + ip_ihl + 20 <= pkt_len
                    {
                        let tcp_start = ip_start + ip_ihl;
                        let tcp_dst = ((kern_read_u8(tcp_start + 2) as u16) << 8)
                            | (kern_read_u8(tcp_start + 3) as u16);
                        if tcp_dst == our_port {
                            let _rx = E1000RxLockGuard::acquire();
                            match kernel_buffer_inbound_tcp_opts(
                                idx, pkt_len, ip_start, ip_ihl, tcp_start, false,
                            ) {
                                Ok(na) => target_need_ack = Some(na),
                                Err(_rejected) => drop_continue = true,
                            }
                        } else {
                            demux_or_count_non_target_frame(
                                Some(idx),
                                pkt_buf as usize,
                                pkt_len,
                                NET_PKT_ARP_REPLY,
                            );
                        }
                    } else {
                        demux_or_count_non_target_frame(
                            Some(idx),
                            pkt_buf as usize,
                            pkt_len,
                            NET_PKT_ARP_REPLY,
                        );
                    }
                }
            }
        }
        if was_arp {
            continue;
        }
        if drop_continue {
            polls += 1;
            continue;
        }
        if let Some(need_ack) = target_need_ack {
            if {
                let _rx = E1000RxLockGuard::acquire();
                SOCKET_RST_RECEIVED[idx]
            } {
                return -(ECONNRESET as isize);
            }
            poll_inbound_tcp_burst(idx, pkt_buf, our_port, need_ack);
            match drain_socket_rx_or_status(idx, buf, max_len, false) {
                RxDrainOutcome::Bytes(n) => return n as isize,
                RxDrainOutcome::RstErr => return -(ECONNRESET as isize),
                RxDrainOutcome::FinEof => {
                    kern_write_u32(sk_base, SOCK_STATE_CLOSE_WAIT);
                    return 0;
                }
                RxDrainOutcome::Empty => {}
            }
        }

        polls += 1;
        if polls > RECV_POLL_LIMIT {
            crate::serial_log(b"[NET] kernel_tcp_recv: timeout\r\n");
            return -110;
        }
    }
}

/// Check if a kernel socket has data available (non-blocking).
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_has_data(fd: i32) -> bool {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return false;
    }
    finalize_incomplete_http_preface_on_recv(idx);
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let state = kern_read_u32(sk_base);
    let ready_now = {
        let _rx = E1000RxLockGuard::acquire();
        SOCKET_RX_LENS[idx] > SOCKET_RX_HEADS[idx] || SOCKET_FIN_RECEIVED[idx]
    };
    if ready_now || state == SOCK_STATE_CLOSE_WAIT {
        return true;
    }
    if state != SOCK_STATE_ESTABLISHED {
        return false;
    }

    let pkt_buf: i64 = NET_PKT_SCRATCH as i64;
    let our_port = kern_read_u32(sk_base + 8) as u16;

    for poll_idx in 0..TCP_HAS_DATA_MAX_POLLS {
        if poll_idx > 0 && poll_idx.is_multiple_of(TCP_HAS_DATA_YIELD_INTERVAL) {
            qemu_yield();
        }
        let burst_ack = {
            let _scratch = lock_net_scratch_rx();
            let recv_len = locked_e1000_recv(pkt_buf);
            if recv_len < 14 {
                None
            } else {
                let pkt_len = recv_len as usize;
                let (eh, el) = (
                    kern_read_u8(pkt_buf as usize + 12),
                    kern_read_u8(pkt_buf as usize + 13),
                );
                if eh == 0x08 && el == 0x06 {
                    handle_arp_or_count(pkt_buf as usize, pkt_len, NET_PKT_ARP_REPLY);
                    None
                } else if eh != 0x08 || el != 0x00 || pkt_len < 14 + 20 + 20 {
                    None
                } else {
                    let ip_start = pkt_buf as usize + 14;
                    let ip_ihl = (kern_read_u8(ip_start) & 0x0F) as usize * 4;
                    if kern_read_u8(ip_start + 9) != 6 {
                        demux_or_count_non_target_frame(
                            Some(idx),
                            pkt_buf as usize,
                            pkt_len,
                            NET_PKT_ARP_REPLY,
                        );
                        None
                    } else if ip_ihl < 20 || 14 + ip_ihl + 20 > pkt_len {
                        None
                    } else {
                        let tcp_start = ip_start + ip_ihl;
                        let tcp_dst = ((kern_read_u8(tcp_start + 2) as u16) << 8)
                            | (kern_read_u8(tcp_start + 3) as u16);
                        if tcp_dst != our_port {
                            demux_or_count_non_target_frame(
                                Some(idx),
                                pkt_buf as usize,
                                pkt_len,
                                NET_PKT_ARP_REPLY,
                            );
                            None
                        } else {
                            let _rx = E1000RxLockGuard::acquire();
                            match kernel_buffer_inbound_tcp_opts(
                                idx, pkt_len, ip_start, ip_ihl, tcp_start, false,
                            ) {
                                Ok(na) => Some(na),
                                Err(_rejected) => {
                                    record_dropped_inbound_tcp_seg();
                                    None
                                }
                            }
                        }
                    }
                }
            }
        };
        if let Some(need_ack) = burst_ack {
            poll_inbound_tcp_burst(idx, pkt_buf, our_port, need_ack);
        }
        if {
            let _rx = E1000RxLockGuard::acquire();
            SOCKET_RX_LENS[idx] > SOCKET_RX_HEADS[idx] || SOCKET_FIN_RECEIVED[idx]
        } {
            return true;
        }
    }

    false
}

/// Close a kernel socket: send FIN and reset the socket table entry.
pub(crate) unsafe fn close_kernel_socket(fd: i32) {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return;
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let state = kern_read_u32(sk_base);

    if is_inet_loopback_fd(fd) {
        inet_loopback_on_close(fd);
    } else if matches!(state, SOCK_STATE_ESTABLISHED | SOCK_STATE_CLOSE_WAIT) {
        let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
        let our_seq = kern_read_u32(conn_base + 4) as i64;
        let peer_seq = kern_read_u32(conn_base + 8) as i64;
        let peer_port = kern_read_u32(conn_base + 12) as i64;
        let our_port = kern_read_u32(sk_base + 8) as i64;
        let pkt_hdr = (MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE) as i64;

        tcp_send_response(pkt_hdr, our_port, peer_port, our_seq, peer_seq, 0x11, 0, 0);
        crate::serial_log(b"[NET] kernel socket: sent FIN+ACK\r\n");
    }

    {
        let _alloc_lock = lock_socket_alloc();
        let _rx = E1000RxLockGuard::acquire();
        kern_write_u32(sk_base, SOCK_STATE_CLOSED);
        clear_kernel_socket_state(idx);
    }
    crate::serial_write(b"[NET] closed kernel socket fd=");
    let mut buf = [0u8; 10];
    let s = crate::format_u32(fd as u32, &mut buf);
    crate::serial_write(s);
    crate::serial_write(b"\r\n");
}

/// Transmits an unconnected `AF_INET` UDP datagram (`SOCK_DGRAM`) via `e1000_send`.
pub(crate) unsafe fn kernel_udp_sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    dest_addr: *const u8,
    addrlen: u32,
) -> isize {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return set_errno_ret(EBADF) as isize;
    }
    if addrlen < 16 || dest_addr.is_null() {
        return set_errno_ret(EINVAL) as isize;
    }
    if len > 1472 {
        return set_errno_ret(EINVAL) as isize;
    }
    if len > 0 && !crate::process::access_ok_read(buf as u64, len as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    let sa = {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::read_unaligned(dest_addr.cast::<sockaddr_in>())
    };
    if sa.sin_family != 2 {
        return set_errno_ret(EAFNOSUPPORT) as isize;
    }
    let dst_ip = sa.sin_addr.to_le_bytes();
    let dst_port = u16::from_be(sa.sin_port);
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let mut src_port = kern_read_u32(sk_base + 8) as u16;
    if src_port == 0 {
        src_port = alloc_csprng_ephemeral_port();
        kern_write_u32(sk_base + 8, u32::from(src_port));
    }
    let src_ip = if dst_ip == [255, 255, 255, 255] && SOCKET_LOCAL_IPS[idx] == [0, 0, 0, 0] {
        [0, 0, 0, 0]
    } else if SOCKET_LOCAL_IPS[idx] != [0, 0, 0, 0] {
        SOCKET_LOCAL_IPS[idx]
    } else {
        OUR_IP
    };
    let dst_mac = if dst_ip == [255, 255, 255, 255] {
        [0xff; 6]
    } else {
        GATEWAY_MAC
    };

    let _tx_lock = lock_e1000_tx();
    let pkt_base = NET_PKT_UDP_TX;
    for (i, &b) in dst_mac.iter().enumerate() {
        kern_write_u8(pkt_base + i, b);
    }
    for (i, &b) in OUR_MAC.iter().enumerate() {
        kern_write_u8(pkt_base + 6 + i, b);
    }
    kern_write_u8(pkt_base + 12, 0x08);
    kern_write_u8(pkt_base + 13, 0x00);

    let udp_len = (8 + len) as u16;
    let ip_total = 20 + udp_len;
    let ip_start = pkt_base + 14;
    kern_write_u8(ip_start, 0x45);
    kern_write_u8(ip_start + 1, 0x00);
    net_write_u16_be(ip_start + 2, ip_total);
    net_write_u16_be(ip_start + 4, src_port);
    net_write_u16_be(ip_start + 6, 0x4000);
    kern_write_u8(ip_start + 8, 64);
    kern_write_u8(ip_start + 9, 17);
    net_write_u16_be(ip_start + 10, 0);
    for (i, &b) in src_ip.iter().enumerate() {
        kern_write_u8(ip_start + 12 + i, b);
    }
    for (i, &b) in dst_ip.iter().enumerate() {
        kern_write_u8(ip_start + 16 + i, b);
    }
    let cksum = ip_checksum(ip_start, 20);
    net_write_u16_be(ip_start + 10, cksum);

    let udp_start = ip_start + 20;
    net_write_u16_be(udp_start, src_port);
    net_write_u16_be(udp_start + 2, dst_port);
    net_write_u16_be(udp_start + 4, udp_len);
    net_write_u16_be(udp_start + 6, 0);
    if len > 0 {
        let dst_payload = super::kern_ptr_mut(udp_start + 8);
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping(buf, dst_payload, len);
    }
    if raw_e1000_send(pkt_base as i64, (14 + ip_total as usize) as i64) < 0 {
        return set_errno_ret(EIO) as isize;
    }
    len as isize
}

pub(crate) unsafe fn build_outbound_pkt_header(buf_addr: usize, dest_ip: [u8; 4]) {
    for (i, &b) in OUR_MAC.iter().enumerate() {
        kern_write_u8(buf_addr + i, b);
    }
    for (i, &b) in GATEWAY_MAC.iter().enumerate() {
        kern_write_u8(buf_addr + 6 + i, b);
    }
    kern_write_u8(buf_addr + 12, 0x08);
    kern_write_u8(buf_addr + 13, 0x00);

    let ip_start = buf_addr + 14;
    kern_write_u8(ip_start, 0x45);
    kern_write_u8(ip_start + 1, 0x00);
    for i in 2..12 {
        kern_write_u8(ip_start + i, 0);
    }
    kern_write_u8(ip_start + 12, dest_ip[0]);
    kern_write_u8(ip_start + 13, dest_ip[1]);
    kern_write_u8(ip_start + 14, dest_ip[2]);
    kern_write_u8(ip_start + 15, dest_ip[3]);
    kern_write_u8(ip_start + 16, OUR_IP[0]);
    kern_write_u8(ip_start + 17, OUR_IP[1]);
    kern_write_u8(ip_start + 18, OUR_IP[2]);
    kern_write_u8(ip_start + 19, OUR_IP[3]);
}

pub(super) unsafe fn complete_syn_ack_handshake(
    p: &SynAckAttemptParams,
    pkt_buf: i64,
    recv_len: i64,
    tcp_start: usize,
) -> i32 {
    let server_seq = ((kern_read_u8(tcp_start + 4) as u32) << 24)
        | ((kern_read_u8(tcp_start + 5) as u32) << 16)
        | ((kern_read_u8(tcp_start + 6) as u32) << 8)
        | (kern_read_u8(tcp_start + 7) as u32);
    let server_ack = ((kern_read_u8(tcp_start + 8) as u32) << 24)
        | ((kern_read_u8(tcp_start + 9) as u32) << 16)
        | ((kern_read_u8(tcp_start + 10) as u32) << 8)
        | (kern_read_u8(tcp_start + 11) as u32);
    let peer_seq = server_seq.wrapping_add(1);
    let hdr_copy_len = KERN_SOCKET_PKT_HDR_SIZE.min(recv_len as usize);
    let (src_hdr_ptr, dst_hdr_ptr) = (
        kern_ptr_const(pkt_buf as usize),
        kern_ptr_mut(p.pkt_hdr_addr),
    );
    core::ptr::copy_nonoverlapping(src_hdr_ptr, dst_hdr_ptr, hdr_copy_len);
    tcp_send_response(
        p.pkt_hdr_addr as i64,
        p.src_port as i64,
        p.dest_port as i64,
        server_ack as i64,
        peer_seq as i64,
        16,
        0,
        0,
    );
    let _rx = E1000RxLockGuard::acquire();
    let conn_base = MEM_SOCKET_CONN_STATE + p.idx * KERN_SOCKET_CONN_SIZE;
    kern_write_u32(conn_base + 4, server_ack);
    kern_write_u32(conn_base + 8, peer_seq);
    kern_write_u32(conn_base + 12, p.dest_port as u32);
    kern_write_u32(MEM_SOCKET_RX_LEN + p.idx * 4, 0);
    SOCKET_PEER_IPS[p.idx] = p.dest_ip;
    SOCKET_RX_HEADS[p.idx] = 0;
    SOCKET_RX_LENS[p.idx] = 0;
    SOCKET_FIN_RECEIVED[p.idx] = false;
    SOCKET_RST_RECEIVED[p.idx] = false;
    kern_write_u32(conn_base, SOCK_STATE_ESTABLISHED);
    kern_write_u32(p.sk_base, SOCK_STATE_ESTABLISHED);
    0
}
