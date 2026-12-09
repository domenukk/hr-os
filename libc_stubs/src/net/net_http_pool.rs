//! HTTP/1.1 persistent `Keep-Alive` TCP connection pool and RFC 9112 response-framing
//! completion detector for bare-metal `libc_stubs::net`.

use core::sync::atomic::{AtomicBool, Ordering};

use super::{
    close_kernel_socket, kern_read_u32, starts_with_ignore_ascii_case, KERNEL_FD_BASE,
    KERN_SOCKET_ENTRY_SIZE, MEM_SOCKET_TABLE, SOCKET_FIN_RECEIVED, SOCKET_RX_HEADS, SOCKET_RX_LENS,
    SOCK_STATE_ESTABLISHED,
};

pub(crate) const HTTP_KEEPALIVE_POOL_CAP: usize = 4;
const HTTP_KEEPALIVE_IDLE_TICKS: i64 = 1_500; // ~15s at 100 Hz PIT

#[derive(Clone, Copy)]
struct PooledHttpSocket {
    in_use: bool,
    dest_ip: [u8; 4],
    port: u16,
    fd: i32,
    stored_tick: i64,
}

impl PooledHttpSocket {
    const fn empty() -> Self {
        Self {
            in_use: false,
            dest_ip: [0; 4],
            port: 0,
            fd: -1,
            stored_tick: 0,
        }
    }
}

static POOL_LOCK: AtomicBool = AtomicBool::new(false);
static mut HTTP_POOL: [PooledHttpSocket; HTTP_KEEPALIVE_POOL_CAP] =
    [PooledHttpSocket::empty(); HTTP_KEEPALIVE_POOL_CAP];

struct PoolLockGuard;
impl PoolLockGuard {
    fn acquire() -> Self {
        while POOL_LOCK.load(Ordering::Relaxed) || POOL_LOCK.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for PoolLockGuard {
    fn drop(&mut self) {
        POOL_LOCK.store(false, Ordering::Release);
    }
}

#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_status_code(status_line: &[u8]) -> Option<(bool, u16)> {
    // Returns (is_http_11_or_higher, status_code)
    let sp1 = status_line.iter().position(|&b| b == b' ')?;
    let ver = &status_line[..sp1];
    let is_http11 = ver == b"HTTP/1.1" || ver == b"HTTP/2" || ver == b"HTTP/2.0";
    let rest = &status_line[sp1 + 1..];
    if rest.len() < 3 || !rest[..3].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = ((rest[0] - b'0') as u16) * 100
        + ((rest[1] - b'0') as u16) * 10
        + ((rest[2] - b'0') as u16);
    Some((is_http11, code))
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn header_list_contains_token(val: &[u8], token: &[u8]) -> bool {
    val.split(|&b| b == b',')
        .any(|part| trim_ows(part).eq_ignore_ascii_case(token))
}

fn parse_dec_usize(s: &[u8]) -> Option<usize> {
    let t = trim_ows(s);
    if t.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in t {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Http11BodyMode {
    NoBody,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkScanOutcome {
    Complete(usize),
    NeedMore,
    Malformed,
}

/// Incremental O(N) HTTP/1.1 response framing cursor avoiding O(N²) header/chunk re-scans
/// across streaming `kernel_tcp_recv` chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Http11FrameCursor {
    header_scan_pos: usize,
    header_end: Option<usize>,
    chunk_pos: usize,
    should_close: bool,
    mode: Http11BodyMode,
}

impl Http11FrameCursor {
    pub(crate) const fn new() -> Self {
        Self {
            header_scan_pos: 0,
            header_end: None,
            chunk_pos: 0,
            should_close: true,
            mode: Http11BodyMode::CloseDelimited,
        }
    }

    fn parse_headers(&mut self, method: &[u8], buf: &[u8], hdr_end: usize) {
        let hdr_block = &buf[..hdr_end - 2]; // keep final header's trailing CRLF
        let Some(first_crlf) = hdr_block.windows(2).position(|w| w == b"\r\n") else {
            self.mode = Http11BodyMode::CloseDelimited;
            return;
        };
        let Some((is_http11, status_code)) = parse_status_code(&hdr_block[..first_crlf]) else {
            self.mode = Http11BodyMode::CloseDelimited;
            return;
        };

        let mut has_chunked = false;
        let mut content_length: Option<usize> = None;
        let mut conn_close = false;
        let mut conn_keep_alive = false;

        let mut cur = first_crlf + 2;
        while cur < hdr_block.len() {
            let Some(rel) = hdr_block[cur..].windows(2).position(|w| w == b"\r\n") else {
                self.mode = Http11BodyMode::CloseDelimited;
                return;
            };
            let line = &hdr_block[cur..cur + rel];
            cur += rel + 2;
            if line.is_empty() {
                break;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let name = trim_ows(&line[..colon]);
            let val = trim_ows(&line[colon + 1..]);
            if name.eq_ignore_ascii_case(b"connection") {
                if header_list_contains_token(val, b"close") {
                    conn_close = true;
                }
                if header_list_contains_token(val, b"keep-alive") {
                    conn_keep_alive = true;
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if header_list_contains_token(val, b"chunked") {
                    has_chunked = true;
                }
            } else if name.eq_ignore_ascii_case(b"content-length") {
                let Some(parsed) = parse_dec_usize(val) else {
                    self.mode = Http11BodyMode::CloseDelimited;
                    return;
                };
                if let Some(prev) = content_length {
                    if prev != parsed {
                        // Conflicting Content-Length: fail closed, never pool!
                        self.mode = Http11BodyMode::CloseDelimited;
                        return;
                    }
                }
                content_length = Some(parsed);
            } else if starts_with_ignore_ascii_case(name, b"upgrade") {
                conn_close = true;
            }
        }

        self.should_close = conn_close || (!is_http11 && !conn_keep_alive);
        let no_body = method.eq_ignore_ascii_case(b"HEAD")
            || (100..200).contains(&status_code)
            || status_code == 204
            || status_code == 304;
        self.mode = if no_body {
            Http11BodyMode::NoBody
        } else if has_chunked {
            Http11BodyMode::Chunked
        } else if let Some(cl) = content_length {
            Http11BodyMode::ContentLength(cl)
        } else {
            Http11BodyMode::CloseDelimited
        };
    }

    fn advance_chunked(&mut self, body: &[u8]) -> ChunkScanOutcome {
        let mut pos = self.chunk_pos;
        loop {
            let Some(rem) = body.get(pos..) else {
                return ChunkScanOutcome::NeedMore;
            };
            let Some(crlf) = rem.windows(2).position(|w| w == b"\r\n") else {
                return ChunkScanOutcome::NeedMore;
            };
            let line = &rem[..crlf];
            let hex_part = match line.iter().position(|&b| b == b';') {
                Some(semi) => trim_ows(&line[..semi]),
                None => trim_ows(line),
            };
            if hex_part.is_empty() {
                return ChunkScanOutcome::Malformed;
            }
            let mut chunk_size = 0usize;
            for &b in hex_part {
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as usize,
                    b'a'..=b'f' => (b - b'a' + 10) as usize,
                    b'A'..=b'F' => (b - b'A' + 10) as usize,
                    _ => return ChunkScanOutcome::Malformed,
                };
                let Some(next_sz) = chunk_size.checked_mul(16).and_then(|v| v.checked_add(d))
                else {
                    return ChunkScanOutcome::Malformed;
                };
                chunk_size = next_sz;
            }
            let Some(data_start) = pos.checked_add(crlf + 2) else {
                return ChunkScanOutcome::Malformed;
            };
            if chunk_size == 0 {
                // Optional trailer fields terminated by an empty CRLF line.
                let Some(tail) = body.get(data_start..) else {
                    return ChunkScanOutcome::NeedMore;
                };
                if tail.starts_with(b"\r\n") {
                    return ChunkScanOutcome::Complete(data_start + 2);
                }
                if let Some(end_trailers) = tail.windows(4).position(|w| w == b"\r\n\r\n") {
                    return ChunkScanOutcome::Complete(data_start + end_trailers + 4);
                }
                return ChunkScanOutcome::NeedMore;
            }
            let Some(after_data) = data_start.checked_add(chunk_size) else {
                return ChunkScanOutcome::Malformed;
            };
            let Some(after_crlf) = after_data.checked_add(2) else {
                return ChunkScanOutcome::Malformed;
            };
            if body.len() < after_crlf {
                return ChunkScanOutcome::NeedMore;
            }
            if &body[after_data..after_crlf] != b"\r\n" {
                return ChunkScanOutcome::Malformed;
            }
            pos = after_crlf;
            self.chunk_pos = pos;
        }
    }

    /// Advances the framing state on the growing response prefix `buf`.
    ///
    /// Returns `Some((complete_wire_len, server_wants_close))` once full framing has arrived.
    pub(crate) fn poll(&mut self, method: &[u8], buf: &[u8]) -> Option<(usize, bool)> {
        let hdr_end = match self.header_end {
            Some(end) => end,
            None => {
                let search_from = self.header_scan_pos.saturating_sub(3);
                let Some(rel_end) = find_header_end(&buf[search_from..]) else {
                    self.header_scan_pos = buf.len();
                    return None;
                };
                let abs_end = search_from + rel_end;
                self.header_end = Some(abs_end);
                self.parse_headers(method, buf, abs_end);
                abs_end
            }
        };

        match self.mode {
            Http11BodyMode::NoBody => Some((hdr_end, self.should_close)),
            Http11BodyMode::CloseDelimited => None,
            Http11BodyMode::ContentLength(cl) => {
                let total = hdr_end.checked_add(cl)?;
                if buf.len() >= total {
                    Some((total, self.should_close))
                } else {
                    None
                }
            }
            Http11BodyMode::Chunked => match self.advance_chunked(&buf[hdr_end..]) {
                ChunkScanOutcome::Complete(body_len) => {
                    Some((hdr_end.checked_add(body_len)?, self.should_close))
                }
                ChunkScanOutcome::NeedMore => None,
                ChunkScanOutcome::Malformed => {
                    self.mode = Http11BodyMode::CloseDelimited;
                    None
                }
            },
        }
    }
}

/// Detects whether `buf` contains a complete RFC 9112 HTTP/1.1 response message.
///
/// Returns `Some((complete_wire_len, server_wants_close))` once full framing has arrived.
/// Returns `None` if headers or body are still incomplete (or close-delimited without length).
#[cfg(test)]
pub(crate) fn detect_complete_http11_response(method: &[u8], buf: &[u8]) -> Option<(usize, bool)> {
    let mut cursor = Http11FrameCursor::new();
    cursor.poll(method, buf)
}

/// Returns `true` iff `fd` is an open `ESTABLISHED` kernel TCP socket with no peer `FIN`
/// pending and zero unread bytes left in its receive buffer.
pub(crate) unsafe fn is_kernel_socket_keepalive_eligible(fd: i32) -> bool {
    if fd < KERNEL_FD_BASE {
        return false;
    }
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= 16 {
        return false;
    }
    let _rx = super::E1000RxLockGuard::acquire();
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    kern_read_u32(sk_base) == SOCK_STATE_ESTABLISHED
        && !SOCKET_FIN_RECEIVED[idx]
        && SOCKET_RX_HEADS[idx] == SOCKET_RX_LENS[idx]
}

/// Closes and clears all sockets currently stored in the HTTP/1.1 keep-alive pool.
#[cfg(test)]
pub(crate) unsafe fn close_all_pooled_http_sockets() {
    let mut fds = [-1i32; HTTP_KEEPALIVE_POOL_CAP];
    let mut cnt = 0usize;
    {
        let _guard = PoolLockGuard::acquire();
        let pool = &mut *core::ptr::addr_of_mut!(HTTP_POOL);
        for slot in pool.iter_mut() {
            if slot.in_use {
                fds[cnt] = slot.fd;
                cnt += 1;
                *slot = PooledHttpSocket::empty();
            }
        }
    }
    for &fd in &fds[..cnt] {
        if fd >= 0 {
            close_kernel_socket(fd);
        }
    }
}

/// Takes a live pooled TCP socket matching `(dest_ip, port)` if not expired, closing expired entries.
pub(crate) unsafe fn take_pooled_http_socket(
    dest_ip: [u8; 4],
    port: u16,
    now_ticks: i64,
) -> Option<i32> {
    let mut expired_fds = [-1i32; HTTP_KEEPALIVE_POOL_CAP];
    let mut expired_cnt = 0usize;
    let mut matched_fd = None;
    {
        let _guard = PoolLockGuard::acquire();
        let pool = &mut *core::ptr::addr_of_mut!(HTTP_POOL);
        for slot in pool.iter_mut() {
            if !slot.in_use {
                continue;
            }
            if now_ticks.saturating_sub(slot.stored_tick) > HTTP_KEEPALIVE_IDLE_TICKS {
                expired_fds[expired_cnt] = slot.fd;
                expired_cnt += 1;
                *slot = PooledHttpSocket::empty();
                continue;
            }
            if matched_fd.is_none() && slot.dest_ip == dest_ip && slot.port == port {
                matched_fd = Some(slot.fd);
                *slot = PooledHttpSocket::empty();
            }
        }
    }
    for &fd in &expired_fds[..expired_cnt] {
        if fd >= 0 {
            close_kernel_socket(fd);
        }
    }
    matched_fd
}

/// Returns an idle keep-alive socket to the pool (evicting the oldest entry if full).
pub(crate) unsafe fn return_pooled_http_socket(
    dest_ip: [u8; 4],
    port: u16,
    fd: i32,
    now_ticks: i64,
) {
    if fd < 0 {
        return;
    }
    let evicted_fd;
    {
        let _guard = PoolLockGuard::acquire();
        let pool = &mut *core::ptr::addr_of_mut!(HTTP_POOL);
        if let Some(empty) = pool.iter_mut().find(|s| !s.in_use) {
            *empty = PooledHttpSocket {
                in_use: true,
                dest_ip,
                port,
                fd,
                stored_tick: now_ticks,
            };
            return;
        }
        let mut oldest_idx = 0usize;
        let mut oldest_tick = i64::MAX;
        for (idx, slot) in pool.iter().enumerate() {
            if slot.stored_tick < oldest_tick {
                oldest_tick = slot.stored_tick;
                oldest_idx = idx;
            }
        }
        evicted_fd = pool[oldest_idx].fd;
        pool[oldest_idx] = PooledHttpSocket {
            in_use: true,
            dest_ip,
            port,
            fd,
            stored_tick: now_ticks,
        };
    }
    if evicted_fd >= 0 && evicted_fd != fd {
        close_kernel_socket(evicted_fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http11_keepalive_framing_content_length_chunked_and_close() {
        let cl_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
        assert_eq!(
            detect_complete_http11_response(b"GET", &cl_resp[..cl_resp.len() - 1]),
            None
        );
        assert_eq!(
            detect_complete_http11_response(b"GET", cl_resp),
            Some((cl_resp.len(), false))
        );

        let close_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        assert_eq!(
            detect_complete_http11_response(b"GET", close_resp),
            Some((close_resp.len(), true))
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
        assert_eq!(
            detect_complete_http11_response(b"GET", &chunked[..chunked.len() - 2]),
            None
        );
        assert_eq!(
            detect_complete_http11_response(b"GET", chunked),
            Some((chunked.len(), false))
        );

        let head_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n";
        assert_eq!(
            detect_complete_http11_response(b"HEAD", head_resp),
            Some((head_resp.len(), false))
        );

        // Close-delimited body (no CL, no chunked) must NOT be treated as framed for keep-alive.
        let eof_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstreaming";
        assert_eq!(detect_complete_http11_response(b"GET", eof_resp), None);

        // Incremental byte-by-byte streaming via Http11FrameCursor matches one-shot detection.
        let mut cursor = Http11FrameCursor::new();
        for end in 1..chunked.len() {
            assert_eq!(cursor.poll(b"GET", &chunked[..end]), None);
        }
        assert_eq!(cursor.poll(b"GET", chunked), Some((chunked.len(), false)));
        assert_eq!(cursor.header_end, Some(47));
        assert!(cursor.chunk_pos > 0);

        let chunked_trailer =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-End: 1\r\n\r\n";
        let mut tcursor = Http11FrameCursor::new();
        for end in 1..chunked_trailer.len() {
            assert_eq!(tcursor.poll(b"GET", &chunked_trailer[..end]), None);
        }
        assert_eq!(
            tcursor.poll(b"GET", chunked_trailer),
            Some((chunked_trailer.len(), false))
        );

        let mut cl_cursor = Http11FrameCursor::new();
        for end in 1..cl_resp.len() {
            assert_eq!(cl_cursor.poll(b"GET", &cl_resp[..end]), None);
        }
        assert_eq!(
            cl_cursor.poll(b"GET", cl_resp),
            Some((cl_resp.len(), false))
        );
    }

    #[test]
    fn test_keepalive_pool_take_return_and_idle_expiry() {
        unsafe {
            {
                let _g = PoolLockGuard::acquire();
                *core::ptr::addr_of_mut!(HTTP_POOL) =
                    [PooledHttpSocket::empty(); HTTP_KEEPALIVE_POOL_CAP];
            }
            let ip = [10, 0, 2, 2];
            return_pooled_http_socket(ip, 18080, 77, 100);
            assert_eq!(take_pooled_http_socket(ip, 18080, 200), Some(77));
            assert_eq!(take_pooled_http_socket(ip, 18080, 200), None);

            // Expired entry (> 1500 ticks) is evicted rather than reused.
            return_pooled_http_socket(ip, 18080, 78, 100);
            assert_eq!(take_pooled_http_socket(ip, 18080, 2000), None);
        }
    }
}
