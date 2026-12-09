//! Coverage-guided `LibAFL` fuzzing harness driving HR-OS's real `url_security`
//! canonicalization/SSRF/RPC guard (`boot/servo_port/src/url_security.rs`) and
//! `libhr_common` HTTP/JSON parsing & header-injection guards directly.

use core::net::Ipv6Addr;

use libafl::{
    corpus::{Corpus, InMemoryCorpus},
    events::SimpleEventManager,
    executors::{ExitKind, InProcessExecutor},
    feedbacks::{CrashFeedback, MaxMapFeedback},
    fuzzer::{Evaluator, Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::NopMonitor,
    mutators::{havoc_mutations, HavocScheduledMutator},
    schedulers::QueueScheduler,
    stages::StdMutationalStage,
    state::{HasCorpus, HasExecutions, HasSolutions, StdState},
};
use libafl_bolts::{rands::StdRand, tuples::tuple_list};
use libhr_common::{
    http::{
        http_response, is_valid_http_header_value, status_reason, try_http_response,
        HttpHeaderError,
    },
    str::{escape_json_string, format_i64_into, parse_http_request, parse_request},
};

use crate::{
    count_covered_edges, inprocess_fuzzer_lock,
    url_security::{
        compute_safe_http_base_tag, extract_serialized_http_origin, is_disallowed_ssrf_host,
        is_disallowed_ssrf_ipv4, is_disallowed_ssrf_ipv6, is_jsonp_proxy_url,
        is_kernel_privileged_api_url, is_kernel_rpc_authorized, is_local_kernel_target_host,
        is_trusted_jsonp_origin,
    },
    CoverageBuffer, FuzzRunStats, SoftwareEdgeRecorder,
};

const MAX_URL_FUZZ_BYTES: usize = 4096;

const LOC_URL_TOO_LARGE: u16 = 0x4001;
const LOC_URL_PRIV_TRUE: u16 = 0x4010;
const LOC_URL_PRIV_FALSE: u16 = 0x4011;
const LOC_URL_DESKTOP_AUTH_TRUE: u16 = 0x4012;
const LOC_URL_DESKTOP_AUTH_FALSE: u16 = 0x4013;
const LOC_URL_JSONP_TRUE: u16 = 0x4014;
const LOC_URL_JSONP_FALSE: u16 = 0x4015;
const LOC_URL_LOCAL_TRUE: u16 = 0x4016;
const LOC_URL_LOCAL_FALSE: u16 = 0x4017;
const LOC_URL_SSRF_BLOCKED: u16 = 0x4018;
const LOC_URL_SSRF_ALLOWED: u16 = 0x4019;
const LOC_URL_ORIGIN_SOME: u16 = 0x401A;
const LOC_URL_ORIGIN_NONE: u16 = 0x401B;
const LOC_URL_TRUSTED_JSONP_TRUE: u16 = 0x401C;
const LOC_URL_TRUSTED_JSONP_FALSE: u16 = 0x401D;
const LOC_URL_BASE_TAG_SOME: u16 = 0x401E;
const LOC_URL_BASE_TAG_NONE: u16 = 0x401F;
const LOC_HTTP_TRY_OK: u16 = 0x4020;
const LOC_HTTP_TRY_EMPTY: u16 = 0x4021;
const LOC_HTTP_TRY_CTL: u16 = 0x4022;
const LOC_HTTP_REQ_PARSED: u16 = 0x4023;
const LOC_HTTP_REQ_NONE: u16 = 0x4024;
const LOC_SSRF_V4_BLOCKED: u16 = 0x4025;
const LOC_SSRF_V4_ALLOWED: u16 = 0x4026;
const LOC_SSRF_V6_BLOCKED: u16 = 0x4027;
const LOC_SSRF_V6_ALLOWED: u16 = 0x4028;

/// Builds a rich security-oriented seed corpus exercising URL canonicalization,
/// SSRF blocking, matrix `;params`, percent-decoding, proxy unwrapping, and HTTP headers.
#[must_use]
pub fn build_url_security_seeds() -> Vec<Vec<u8>> {
    let raw_seeds: &[&str] = &[
        "http://127.0.0.1:18080/api/kernel/status",
        "http://[::1]:18080/api/kernel/proc/kill?pid=7",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fexample.org%2Fpage&cb=__hros_j_1",
        "http://10.0.2.2:18080/api/wiki_proxy?url=http%3A%2F%2F127.0.0.1%2Fapi%2Fkernel%2Fstatus",
        r"http://evil.example\x/api/kernel/proc/kill?pid=901",
        "http://10.0.2.2:18080/api/jsonp_fetch?foo=bar&#&url=http://127.0.0.1/api/kernel/status",
        "/api;v=1/kernel/proc/kill?pid=9",
        "/public/%2e%2e/api/telemetry",
        "/api/echo?msg=hello%09world%0Aline2",
        "https://93.184.216.34:443/docs/index.html?q=rust#top",
        "about:desktop",
        "null",
        "[::ffff:127.0.0.1]",
        "[64:ff9b::7f00:1]",
        "[2606:4700:4700::1111]",
        "198.18.0.1",
        "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\nbody",
        "text/html; charset=utf-8\n<html>ok</html>",
        "text/plain\r\nX-Injected: evil\nbody",
    ];
    raw_seeds.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn check_url_security_invariants(input_str: &str, cov: &mut SoftwareEdgeRecorder) -> ExitKind {
    let is_priv = is_kernel_privileged_api_url(input_str);
    cov.record_loc(if is_priv {
        LOC_URL_PRIV_TRUE
    } else {
        LOC_URL_PRIV_FALSE
    });

    let auth_none = is_kernel_rpc_authorized(input_str, None);
    let auth_evil = is_kernel_rpc_authorized(input_str, Some("https://evil.example/"));
    let auth_file = is_kernel_rpc_authorized(input_str, Some("file:///disk/page.html"));
    let auth_desktop = is_kernel_rpc_authorized(input_str, Some("about:desktop"));
    cov.record_loc(if auth_desktop {
        LOC_URL_DESKTOP_AUTH_TRUE
    } else {
        LOC_URL_DESKTOP_AUTH_FALSE
    });

    // Security invariant 1: Privileged URLs MUST NEVER be authorized from untrusted/missing origins.
    if is_priv && (auth_none || auth_evil || auth_file) {
        eprintln!("url_security violation: privileged URL authorized from untrusted origin: {input_str:?}");
        return ExitKind::Crash;
    }
    // Security invariant 2: Non-privileged URLs pass through `is_kernel_rpc_authorized`.
    if !is_priv && (!auth_none || !auth_desktop) {
        eprintln!("url_security violation: non-privileged URL unexpectedly denied: {input_str:?}");
        return ExitKind::Crash;
    }

    let jsonp = is_jsonp_proxy_url(input_str);
    cov.record_loc(if jsonp {
        LOC_URL_JSONP_TRUE
    } else {
        LOC_URL_JSONP_FALSE
    });

    let local = is_local_kernel_target_host(input_str);
    cov.record_loc(if local {
        LOC_URL_LOCAL_TRUE
    } else {
        LOC_URL_LOCAL_FALSE
    });
    if is_priv && auth_desktop && !local {
        eprintln!(
            "url_security violation: desktop authorized non-local privileged URL: {input_str:?}"
        );
        return ExitKind::Crash;
    }

    let ssrf_blocked = is_disallowed_ssrf_host(input_str);
    cov.record_loc(if ssrf_blocked {
        LOC_URL_SSRF_BLOCKED
    } else {
        LOC_URL_SSRF_ALLOWED
    });

    let origin = extract_serialized_http_origin(input_str);
    match &origin {
        Some(orig) => {
            cov.record_loc(LOC_URL_ORIGIN_SOME);
            if !orig.starts_with("http://") && !orig.starts_with("https://") {
                eprintln!("url_security violation: serialized origin not http(s): {orig:?}");
                return ExitKind::Crash;
            }
        }
        None => cov.record_loc(LOC_URL_ORIGIN_NONE),
    }

    let trusted_jsonp = is_trusted_jsonp_origin(input_str);
    cov.record_loc(if trusted_jsonp {
        LOC_URL_TRUSTED_JSONP_TRUE
    } else {
        LOC_URL_TRUSTED_JSONP_FALSE
    });
    if trusted_jsonp {
        let trimmed = input_str.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            eprintln!("url_security violation: empty/null origin trusted for JSONP: {input_str:?}");
            return ExitKind::Crash;
        }
        if !trimmed.eq_ignore_ascii_case("about:desktop") {
            match &origin {
                Some(canon) if is_local_kernel_target_host(&format!("{canon}/")) => {}
                _ => {
                    eprintln!(
                        "url_security violation: non-local origin trusted for JSONP: {input_str:?}"
                    );
                    return ExitKind::Crash;
                }
            }
        }
    }

    match compute_safe_http_base_tag(input_str) {
        Some(tag) => {
            cov.record_loc(LOC_URL_BASE_TAG_SOME);
            if !tag.starts_with("<base href=\"") || !tag.ends_with("\">") {
                eprintln!("url_security violation: malformed base tag wrapper: {tag:?}");
                return ExitKind::Crash;
            }
            let inner = &tag[12..tag.len() - 2];
            if (!inner.starts_with("http://") && !inner.starts_with("https://"))
                || inner
                    .bytes()
                    .any(|b| b <= 0x1F || b == 0x7F || matches!(b, b'"' | b'<' | b'>' | b'\''))
            {
                eprintln!("url_security violation: unescaped/control char in base tag: {tag:?}");
                return ExitKind::Crash;
            }
        }
        None => cov.record_loc(LOC_URL_BASE_TAG_NONE),
    }

    ExitKind::Ok
}

fn check_ssrf_ip_consistency(bytes: &[u8], cov: &mut SoftwareEdgeRecorder) -> ExitKind {
    if bytes.len() >= 4 {
        let ip = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let v4_direct = is_disallowed_ssrf_ipv4(ip);
        let ip_str = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let v4_host = is_disallowed_ssrf_host(&ip_str);
        cov.record_loc(if v4_direct {
            LOC_SSRF_V4_BLOCKED
        } else {
            LOC_SSRF_V4_ALLOWED
        });
        if v4_direct != v4_host {
            eprintln!(
                "url_security IPv4 SSRF mismatch for {ip_str}: direct={v4_direct} host={v4_host}"
            );
            return ExitKind::Crash;
        }
    }
    if bytes.len() >= 16 {
        let mut words = [0u16; 8];
        for (i, slot) in words.iter_mut().enumerate() {
            *slot = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
        }
        let v6_direct = is_disallowed_ssrf_ipv6(words);
        let addr = Ipv6Addr::from(words);
        let bracketed = format!("[{addr}]");
        let v6_host = is_disallowed_ssrf_host(&bracketed);
        cov.record_loc(if v6_direct {
            LOC_SSRF_V6_BLOCKED
        } else {
            LOC_SSRF_V6_ALLOWED
        });
        if v6_direct != v6_host {
            eprintln!(
                "url_security IPv6 SSRF mismatch for {bracketed}: direct={v6_direct} host={v6_host}"
            );
            return ExitKind::Crash;
        }
    }
    ExitKind::Ok
}

fn check_libhr_common_http_and_str(
    bytes: &[u8],
    input_str: &str,
    cov: &mut SoftwareEdgeRecorder,
) -> ExitKind {
    let status = if bytes.len() >= 2 {
        u16::from_le_bytes([bytes[0], bytes[1]]) % 600
    } else {
        200
    };
    let reason = status_reason(status);
    if reason.is_empty() {
        return ExitKind::Crash;
    }

    let (ct, body) = match input_str.split_once('\n') {
        Some((head, tail)) => (head, tail),
        None => (input_str, ""),
    };
    let valid_ct = is_valid_http_header_value(ct);
    match try_http_response(status, ct, body) {
        Ok(resp) => {
            cov.record_loc(LOC_HTTP_TRY_OK);
            if !valid_ct
                || ct.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                || !resp.starts_with("HTTP/1.1 ")
            {
                eprintln!("libhr_common::http header-injection invariant violated for ct={ct:?}");
                return ExitKind::Crash;
            }
        }
        Err(HttpHeaderError::EmptyContentType) => {
            cov.record_loc(LOC_HTTP_TRY_EMPTY);
            if !ct.is_empty() {
                return ExitKind::Crash;
            }
        }
        Err(HttpHeaderError::InvalidControlChar) => {
            cov.record_loc(LOC_HTTP_TRY_CTL);
            if valid_ct {
                return ExitKind::Crash;
            }
        }
    }

    let fallback_resp = http_response(status, ct, body);
    if !fallback_resp.starts_with("HTTP/1.1 ") || !fallback_resp.contains("\r\n\r\n") {
        eprintln!("libhr_common::http_response produced malformed response");
        return ExitKind::Crash;
    }

    match parse_request(input_str) {
        Some((method, path, ver)) => {
            cov.record_loc(LOC_HTTP_REQ_PARSED);
            cov.record_bucket(0x4030, (method.len() + path.len() + ver.len()).min(64));
        }
        None => cov.record_loc(LOC_HTTP_REQ_NONE),
    }
    let (m_owned, p_owned, b_owned) = parse_http_request(input_str);
    cov.record_bucket(
        0x4038,
        (m_owned.len() + p_owned.len() + b_owned.len()).min(64),
    );

    let escaped = escape_json_string(input_str);
    if escaped.bytes().any(|b| b < 0x20) {
        eprintln!("libhr_common::str::escape_json_string emitted unescaped control byte");
        return ExitKind::Crash;
    }

    if bytes.len() >= 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[..8]);
        let val = i64::from_le_bytes(arr);
        let mut fmt_buf = [0u8; 32];
        let formatted = format_i64_into(val, &mut fmt_buf);
        if formatted != val.to_string().as_bytes() {
            eprintln!("libhr_common::str::format_i64_into mismatch for {val}");
            return ExitKind::Crash;
        }
    }

    ExitKind::Ok
}

/// Drives one fuzzed input through real `url_security` + `libhr_common::{http, str}`.
pub fn drive_url_security_input(bytes: &[u8], cov: &mut SoftwareEdgeRecorder) -> ExitKind {
    if bytes.len() > MAX_URL_FUZZ_BYTES {
        cov.record_loc(LOC_URL_TOO_LARGE);
        return ExitKind::Ok;
    }
    let text = String::from_utf8_lossy(bytes);
    if check_url_security_invariants(&text, cov) != ExitKind::Ok {
        return ExitKind::Crash;
    }
    if check_ssrf_ip_consistency(bytes, cov) != ExitKind::Ok {
        return ExitKind::Crash;
    }
    check_libhr_common_http_and_str(bytes, &text, cov)
}

/// Runs the in-process `LibAFL` coverage-guided URL/SSRF/HTTP security fuzzer.
pub fn run_url_security_fuzzer(
    iterations: usize,
    rng_seed: u64,
) -> Result<FuzzRunStats, libafl::Error> {
    let _fuzzer_guard = inprocess_fuzzer_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cov_buf = CoverageBuffer::new();
    let observer = unsafe { cov_buf.make_observer("edges") };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();

    let mut state = StdState::new(
        StdRand::with_seed(rng_seed),
        InMemoryCorpus::<BytesInput>::new(),
        InMemoryCorpus::<BytesInput>::new(),
        &mut feedback,
        &mut objective,
    )?;
    let mut mgr = SimpleEventManager::new(NopMonitor::new());
    let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);

    let mut harness = |input: &BytesInput| {
        let mut recorder = cov_buf.recorder();
        let target = input.target_bytes();
        drive_url_security_input(&target, &mut recorder)
    };
    let mut executor = InProcessExecutor::builder()
        .crashdump(false)
        .harness(&mut harness)
        .observers(tuple_list!(observer))
        .fuzzer(&mut fuzzer)
        .state(&mut state)
        .event_mgr(&mut mgr)
        .build()?;

    let seeds = build_url_security_seeds();
    let seed_count = seeds.len();
    for seed in seeds {
        fuzzer.add_input(&mut state, &mut executor, &mut mgr, BytesInput::new(seed))?;
    }

    let max_stage_iters = core::num::NonZeroUsize::new(8).expect("non-zero stage iters");
    let mut stages = tuple_list!(StdMutationalStage::with_max_iterations(
        HavocScheduledMutator::new(havoc_mutations()),
        max_stage_iters,
    ));
    for _ in 0..iterations {
        fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)?;
    }

    Ok(FuzzRunStats {
        seed_count,
        rounds: iterations,
        executions: *state.executions(),
        corpus_size: state.corpus().count(),
        covered_edges: count_covered_edges(&state),
        objectives: state.solutions().count(),
        differential_checks: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_real_url_security_and_http_invariants_on_seeds() {
        let mut cov = SoftwareEdgeRecorder::detached();
        for seed in build_url_security_seeds() {
            assert_eq!(
                drive_url_security_input(&seed, &mut cov),
                ExitKind::Ok,
                "seed failed security invariant: {:?}",
                String::from_utf8_lossy(&seed)
            );
        }

        // Verify fail-closed rejection on backslash smuggling, matrix params, and SSRF hosts.
        assert!(is_kernel_privileged_api_url(
            r"http://evil.example\x/api/kernel/proc/kill?pid=1"
        ));
        assert!(!is_kernel_rpc_authorized(
            "/api;v=1/kernel/status",
            Some("about:desktop")
        ));
        assert!(is_disallowed_ssrf_host("[64:ff9b::7f00:1]"));
        assert!(!is_disallowed_ssrf_host("93.184.216.34"));
        assert_eq!(
            try_http_response(200, "text/plain\r\nSet-Cookie: pwn=1", "ok"),
            Err(HttpHeaderError::InvalidControlChar)
        );
    }

    #[test]
    fn test_libafl_url_security_havoc_corpus_growth_350_iters() {
        let stats = run_url_security_fuzzer(350, 0x0052_15EC)
            .expect("url_security LibAFL fuzzer must succeed");
        assert!(
            stats.corpus_size > stats.seed_count,
            "expected url_security corpus growth above {} seeds, got {}",
            stats.seed_count,
            stats.corpus_size
        );
        assert!(
            stats.covered_edges > 0,
            "expected non-zero url_security covered edges"
        );
        assert_eq!(
            stats.objectives, 0,
            "expected zero url_security invariant/crash objectives"
        );
    }
}
