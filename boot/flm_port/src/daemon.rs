//! Resident `HTTP/1.1` local daemon (`FlmHttpDaemon`) serving `/api/kernel/app/flm-chat/*`
//! over loopback TCP sockets (`std::net::TcpListener`).
//!
//! Supports both infinite resident daemon execution (`max_requests == 0`, e.g. when
//! `/mnt/exfat/flm_daemon.cfg` is present on HR-OS) and bounded request loops (`max_requests > 0`)
//! for deterministic integration testing.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};

use crate::{FlmStatus, decode_utf8_arg, routes::dispatch_flm_http};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const READ_CHUNK_BYTES: usize = 4096;

/// Errors returned by [`FlmHttpDaemon`].
#[derive(Debug)]
pub enum DaemonError {
    BindFailed(std::io::Error),
    AcceptFailed(std::io::Error),
    Io(std::io::Error),
    MalformedRequest(&'static str),
}

impl core::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BindFailed(e) => write!(f, "daemon bind failed: {e}"),
            Self::AcceptFailed(e) => write!(f, "daemon accept failed: {e}"),
            Self::Io(e) => write!(f, "daemon socket I/O failed: {e}"),
            Self::MalformedRequest(msg) => write!(f, "malformed HTTP request: {msg}"),
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(header_str: &str) -> Result<usize, DaemonError> {
    for line in header_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let len = val
                .trim()
                .parse::<usize>()
                .map_err(|_e| DaemonError::MalformedRequest("invalid Content-Length"))?;
            if len > MAX_BODY_BYTES {
                return Err(DaemonError::MalformedRequest("request body exceeds limit"));
            }
            return Ok(len);
        }
    }
    Ok(0)
}

fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>), DaemonError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(DaemonError::MalformedRequest("HTTP headers exceed 16 KiB"));
        }
        let n = stream.read(&mut chunk).map_err(DaemonError::Io)?;
        if n == 0 {
            return Err(DaemonError::MalformedRequest("EOF before end of headers"));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &raw[..header_end];
    let header_str = core::str::from_utf8(header_bytes)
        .map_err(|_e| DaemonError::MalformedRequest("non-UTF8 HTTP header"))?;
    let mut first_line_parts = header_str
        .lines()
        .next()
        .ok_or(DaemonError::MalformedRequest("empty request line"))?
        .split_whitespace();
    let method = first_line_parts
        .next()
        .ok_or(DaemonError::MalformedRequest("missing HTTP method"))?
        .to_owned();
    let target = first_line_parts
        .next()
        .ok_or(DaemonError::MalformedRequest("missing request target"))?
        .to_owned();

    let content_len = parse_content_length(header_str)?;
    let body_start = header_end + 4;
    let already = raw.len().saturating_sub(body_start);
    let mut body = Vec::with_capacity(content_len);
    if already > 0 {
        let take = already.min(content_len);
        body.extend_from_slice(&raw[body_start..body_start + take]);
    }
    while body.len() < content_len {
        let rem = content_len - body.len();
        let n = stream
            .read(&mut chunk[..rem.min(READ_CHUNK_BYTES)])
            .map_err(DaemonError::Io)?;
        if n == 0 {
            return Err(DaemonError::MalformedRequest("truncated HTTP request body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((method, target, body))
}

fn handle_client(mut stream: TcpStream) -> Result<(), DaemonError> {
    let resp = match read_http_request(&mut stream) {
        Ok((method, target, body)) => match dispatch_flm_http(&method, &target, &body) {
            Some(http) => http,
            None => {
                let msg = r#"{"ok":false,"error":"not found"}"#;
                format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                    msg.len()
                )
            }
        },
        Err(DaemonError::MalformedRequest(reason)) => {
            let msg = format!(r#"{{"ok":false,"error":"{reason}"}}"#);
            format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            )
        }
        Err(err) => return Err(err),
    };
    stream.write_all(resp.as_bytes()).map_err(DaemonError::Io)?;
    stream.flush().map_err(DaemonError::Io)?;
    Ok(())
}

/// Resident HTTP/1.1 server bound to a local TCP socket.
pub struct FlmHttpDaemon {
    listener: TcpListener,
}

impl FlmHttpDaemon {
    /// Binds a new daemon listener on `bind_addr` (e.g. `"127.0.0.1:18081"` or `"127.0.0.1:0"`).
    ///
    /// # Errors
    /// Returns [`DaemonError::BindFailed`] if binding the socket fails.
    pub fn bind(bind_addr: &str) -> Result<Self, DaemonError> {
        let listener = TcpListener::bind(bind_addr).map_err(DaemonError::BindFailed)?;
        Ok(Self { listener })
    }

    /// Returns the bound local socket address.
    ///
    /// # Errors
    /// Returns [`DaemonError::Io`] if querying the socket address fails.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, DaemonError> {
        self.listener.local_addr().map_err(DaemonError::Io)
    }

    /// Accepts and serves a single HTTP/1.1 connection synchronously.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if accepting or writing the response fails.
    pub fn serve_one(&self) -> Result<(), DaemonError> {
        let (stream, _peer) = self.listener.accept().map_err(DaemonError::AcceptFailed)?;
        handle_client(stream)
    }

    /// Serves `max_requests` connections (or runs indefinitely when `max_requests == 0`),
    /// returning the number of requests served.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if accepting a connection fails fatally.
    pub fn run(&self, max_requests: usize) -> Result<usize, DaemonError> {
        let mut served = 0usize;
        loop {
            self.serve_one()?;
            served = served.saturating_add(1);
            if max_requests > 0 && served >= max_requests {
                return Ok(served);
            }
        }
    }
}

/// Starts the resident `HTTP/1.1` `flm-chat` daemon on `addr_ptr..addr_ptr+addr_len`.
///
/// Pass `max_requests == 0` to serve forever, or `max_requests > 0` to serve a fixed number of
/// requests and return the count served.
///
/// # Safety
/// `addr_ptr..addr_ptr+addr_len` must be a valid UTF-8 socket address slice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_run_http_daemon(
    addr_ptr: *const u8,
    addr_len: usize,
    max_requests: usize,
) -> isize {
    // SAFETY: Caller guarantees `addr_ptr..addr_ptr+addr_len` is valid and readable.
    let addr = match unsafe { decode_utf8_arg(addr_ptr, addr_len, FlmStatus::InvalidPromptUtf8) } {
        Ok(s) => s,
        Err(code) => return code as isize,
    };
    let daemon = match FlmHttpDaemon::bind(addr) {
        Ok(d) => d,
        Err(_err) => return FlmStatus::GenerationFailed as isize,
    };
    match daemon.run(max_requests) {
        Ok(count) => match isize::try_from(count) {
            Ok(n) => n,
            Err(_e) => FlmStatus::LengthOverflow as isize,
        },
        Err(_err) => FlmStatus::GenerationFailed as isize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_serves_multi_request_status_and_404_over_tcp() {
        let daemon = FlmHttpDaemon::bind("127.0.0.1:0").expect("bind ephemeral loopback");
        let addr = daemon.local_addr().expect("local_addr");
        let handle = std::thread::spawn(move || daemon.run(2).expect("serve 2 requests"));

        let mut s1 = TcpStream::connect(addr).expect("connect 1");
        s1.write_all(b"GET /api/kernel/app/flm-chat/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("write 1");
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).expect("read 1");
        assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r1}");
        assert!(r1.contains("\"available\":true"), "got: {r1}");

        let mut s2 = TcpStream::connect(addr).expect("connect 2");
        s2.write_all(b"GET /api/kernel/proc/kill HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("write 2");
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).expect("read 2");
        assert!(r2.starts_with("HTTP/1.1 404 Not Found\r\n"), "got: {r2}");

        let served = handle.join().expect("daemon thread join");
        assert_eq!(served, 2);
    }
}
