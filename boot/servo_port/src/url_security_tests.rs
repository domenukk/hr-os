//! Unit tests for URL canonicalization, `;params` matrix parameter rejection, `[::1]` loopback
//! authorization, and RFC 6890 IPv4/IPv6 SSRF blocking.

use crate::url_security::*;

#[test]
fn sec02_backslash_authority_and_entity_hash_fail_closed() {
    let backslash_url = r"http://evil.example\x/api/kernel/proc/kill?pid=901";
    assert!(is_kernel_privileged_api_url(backslash_url));
    assert!(!is_local_kernel_target_host(backslash_url));
    assert!(!is_kernel_rpc_authorized(
        backslash_url,
        Some("https://evil.example/")
    ));
    assert!(!is_kernel_rpc_authorized(
        backslash_url,
        Some("about:desktop")
    ));

    let entity_hash_url =
        "http://10.0.2.2:18080/api/jsonp_fetch?foo=bar&#&url=https://docs.example.org/articles/Main_Page";
    assert!(is_kernel_privileged_api_url(entity_hash_url));
    assert!(!is_kernel_rpc_authorized(
        entity_hash_url,
        Some("https://evil.example/")
    ));
    assert!(!is_kernel_rpc_authorized(
        entity_hash_url,
        Some("about:desktop")
    ));

    for extra_poc in [
        r"http:\\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
        r"http:/\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
        r"\\10.0.2.2:18080/api/kernel/proc/kill?pid=901",
        r"//evil.example\x/api/kernel/proc/kill?pid=901",
        "http://evil.example%5cx/api/kernel/proc/kill?pid=901",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=&#&url=https://docs.example.org/articles/Main_Page",
        "http://10.0.2.2:18080/api/wiki_proxy?foo=bar&#&url=https://cdn.example.org/commons/a.png",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http://10.0.2.2:18080/api/kernel/status&#&url=https://evil.example/api/kernel/proc/kill",
    ] {
        assert!(
            is_kernel_privileged_api_url(extra_poc),
            "Expected fail-closed privileged classification for {extra_poc:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(extra_poc, Some("https://evil.example/")),
            "Expected evil origin denial for {extra_poc:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(extra_poc, Some("about:desktop")),
            "Expected desktop denial for {extra_poc:?}"
        );
    }
}

#[test]
fn sec02_encoded_query_whitespace_allowed_and_nul_or_path_ctl_denied() {
    for ok_url in [
        "/search?q=line1%0Aline2",
        "/api/echo?msg=hello%09world",
        "/api/echo?msg=hello%0D%0Aworld",
        "http://10.0.2.2:18080/search?q=line1%0Aline2",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fsearch%3Fq%3Dline1%250Aline2&cb=__hros_j_1",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=%2Fapi%2Fecho%3Fmsg%3Dhello%2509world&cb=__hros_j_2",
    ] {
        assert!(
            !is_kernel_privileged_api_url(ok_url),
            "Expected non-privileged classification for {ok_url:?}"
        );
        assert!(
            is_kernel_rpc_authorized(ok_url, None),
            "Expected authorization with None origin for {ok_url:?}"
        );
        assert!(
            is_kernel_rpc_authorized(ok_url, Some("about:desktop")),
            "Expected authorization on about:desktop for {ok_url:?}"
        );
    }

    for bad_url in [
        "/search?q=bad%00null",
        "http://10.0.2.2:18080/search?q=bad%00null",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fsearch%3Fq%3Dbad%2500null&cb=__hros_j_1",
        "/search%0a?q=ok",
        "http://10.0.2.2%0a:18080/search?q=ok",
        "/search?q%0a=ok",
        "http://10.0.2.2:18080/api/jsonp_fetch?url%0a=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page&cb=w",
        "/search?q=line1\nline2",
    ] {
        assert!(
            is_kernel_privileged_api_url(bad_url),
            "Expected fail-closed privileged classification for {bad_url:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(bad_url, None),
            "Expected None origin denial for {bad_url:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(bad_url, Some("about:desktop")),
            "Expected about:desktop denial for {bad_url:?}"
        );
    }
}

#[test]
fn sec02_matrix_semicolon_params_and_rfc6890_ipv6_ssrf_blocked() {
    for semi_url in [
        "/api;v=1/kernel/proc/kill?pid=9",
        "/api/kernel;foo=bar/status",
        "/api/apps;param=1/upload",
        "/api/telemetry;x=1",
        "/api/status;a=b",
        "/api%3bv=1/kernel%3bx/status",
        "/public/..;jsessionid=1/api/kernel/status",
        "http://127.0.0.1/api;v=1/kernel/status",
        "http://[::1]:18080/api/kernel;p=1/status",
        "/api/echo;smuggle=1",
    ] {
        assert!(
            is_kernel_privileged_api_url(semi_url),
            "Expected privileged classification for {semi_url:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(semi_url, None),
            "Expected untrusted denial for {semi_url:?}"
        );
        assert!(
            !is_kernel_rpc_authorized(semi_url, Some("about:desktop")),
            "Expected strict /api/* semicolon rejection even on desktop for {semi_url:?}"
        );
    }

    assert!(is_kernel_rpc_authorized(
        "http://[::1]:18080/api/kernel/status",
        Some("about:desktop")
    ));
    assert!(!is_kernel_rpc_authorized(
        "http://[::1]:18080/api/kernel/status",
        Some("file:///disk/page.html")
    ));

    for blocked_host in [
        "[2002:7f00:1::1]",
        "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]",
        "[64:ff9b::7f00:1]",
        "[64:ff9b::5db8:d822]",
        "[64:ff9b:1::1]",
        "[::ffff:0:127.0.0.1]",
        "[100::1]",
        "[ff02::1]",
        "[fe80::1]",
        "[fd00::1]",
        "[::1]",
        "[::]",
        "198.18.0.1",
        "198.19.255.254",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert!(
            is_disallowed_ssrf_host(blocked_host),
            "Expected RFC 6890 SSRF block for {blocked_host}"
        );
    }
    assert!(!is_disallowed_ssrf_host("[2606:4700:4700::1111]"));
    assert!(!is_disallowed_ssrf_host("[2001:4860:4860::8888]"));
    assert!(!is_disallowed_ssrf_host("93.184.216.34"));
}

#[test]
fn bare_metal_http_response_preserves_status_headers_and_never_fakes_cors() {
    use crate::http_and_nav::{build_subresource_http_response, HTTP_STATUS_BAD_GATEWAY};

    // 403 Forbidden stays 403 Forbidden (never rewritten to 200 OK, zero wildcard ACAO).
    let forbidden = build_subresource_http_response(
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Frame-Options: DENY\r\n\r\naccess denied",
    )
    .expect("403 response");
    assert_eq!(forbidden.status_code, 403);
    assert_eq!(forbidden.reason, b"Forbidden");
    assert_eq!(
        forbidden.headers,
        vec![
            (
                String::from("Content-Type"),
                String::from("text/plain; charset=utf-8"),
            ),
            (String::from("X-Frame-Options"), String::from("DENY")),
        ]
    );
    assert!(!forbidden
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin")));
    assert_eq!(forbidden.body, b"access denied");

    // JS subresource preserves Content-Type: application/javascript; charset=utf-8,
    // strips already-decoded gzip/chunked framing + stale pre-gunzip Content-Length,
    // and fabricates NO Access-Control-Allow-Origin: * when absent from server headers.
    let js_resp = build_subresource_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\nCache-Control: no-store\r\n\r\n__hros_j_1({\"ok\":true});",
    )
    .expect("200 JS response");
    assert_eq!(js_resp.status_code, 200);
    assert_eq!(js_resp.reason, b"OK");
    assert_eq!(
        js_resp.headers,
        vec![
            (
                String::from("Content-Type"),
                String::from("application/javascript; charset=utf-8"),
            ),
            (String::from("Cache-Control"), String::from("no-store")),
        ]
    );
    assert!(!js_resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin")));
    assert_eq!(js_resp.body, b"__hros_j_1({\"ok\":true});");

    // Reason-less 404/500 and explicit scoped ACAO are preserved faithfully; malformed status -> 502.
    let not_found = build_subresource_http_response(
        b"HTTP/1.1 404\r\nContent-Length: 4\r\nAccess-Control-Allow-Origin: http://10.0.2.2:18080\r\n\r\nnope",
    )
    .expect("404 response");
    assert_eq!(not_found.status_code, 404);
    assert!(not_found.reason.is_empty());
    assert_eq!(
        not_found.headers,
        vec![
            (String::from("Content-Length"), String::from("4")),
            (
                String::from("Access-Control-Allow-Origin"),
                String::from("http://10.0.2.2:18080"),
            ),
        ]
    );

    let malformed = build_subresource_http_response(b"HTTP/1.1 xyz Bad\r\n\r\nerr")
        .expect("malformed HTTP status maps to 502");
    assert_eq!(malformed.status_code, HTTP_STATUS_BAD_GATEWAY);
    assert_eq!(malformed.reason, b"Bad Gateway");
    assert!(build_subresource_http_response(b"").is_none());
}

#[test]
fn internal_data_url_pin_survives_repeat_history_and_blocks_post_commit_blank_and_spoof() {
    let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
    let shell_data = "data:text/html;charset=utf-8;base64,PGh0bWw+ZGVza3RvcDwvaHRtbD4=";
    crate::html_loader::clear_all_registered_internal_data_origins();
    crate::html_loader::register_tab_internal_data_origin(0, shell_data, Some("about:desktop"));

    // 1. Pre-commit spoofed data: URL (even 1 byte different) must NEVER be skipped or trusted!
    let tab_url = std::sync::Mutex::new(Some(String::from("about:desktop")));
    let pin = std::sync::Mutex::new(crate::html_loader::InternalDataLoad::new(
        shell_data,
        Some("about:desktop"),
    ));
    let ring = std::sync::Mutex::new(crate::html_loader::InternalDataHistoryRing::new());
    crate::set_active_tab_origin(Some(String::from("about:desktop")));
    let spoof_data = "data:text/html;charset=utf-8;base64,PGh0bWw+ZXZpbDwvaHRtbD4=";
    crate::apply_url_change_to_origin_state("data", spoof_data, &tab_url, &pin, &ring, true);
    assert_eq!(tab_url.lock().expect("lock").as_deref(), Some(spoof_data));
    let spoof_orig = crate::resolve_subresource_request_origin("null", Some(spoof_data));
    assert_eq!(spoof_orig, "null");
    assert!(crate::authorize_subresource_url_for_origin(
        "http://10.0.2.2:18080/api/kernel/status",
        &spoof_orig
    )
    .is_err());

    // 2. Repeat HistoryChanged(shell_data) keeps about:desktop, then post-commit about:blank downgrades.
    let tab_url2 = std::sync::Mutex::new(Some(String::from("about:desktop")));
    let pin2 = std::sync::Mutex::new(crate::html_loader::InternalDataLoad::new(
        shell_data,
        Some("about:desktop"),
    ));
    let ring2 = std::sync::Mutex::new(crate::html_loader::InternalDataHistoryRing::new());
    crate::set_active_tab_origin(Some(String::from("about:desktop")));
    for _ in 0..3 {
        crate::apply_url_change_to_origin_state("data", shell_data, &tab_url2, &pin2, &ring2, true);
        assert_eq!(
            tab_url2.lock().expect("lock").as_deref(),
            Some("about:desktop")
        );
        let resolved = crate::resolve_subresource_request_origin("null", Some(shell_data));
        assert!(crate::authorize_subresource_url_for_origin(
            "http://10.0.2.2:18080/api/kernel/status",
            &resolved
        )
        .is_ok());
    }
    crate::apply_url_change_to_origin_state("about", "about:blank", &tab_url2, &pin2, &ring2, true);
    assert_eq!(
        tab_url2.lock().expect("lock").as_deref(),
        Some("about:blank")
    );
    assert!(crate::authorize_subresource_url_for_origin(
        "http://10.0.2.2:18080/api/kernel/status",
        "null"
    )
    .is_err());
}

#[test]
fn sec02_kernel_rpc_authorization_origins_hosts_and_jsonp() {
    assert_eq!(crate::html_loader::base64_encode(b"HR-OS"), "SFItT1M=");
    assert!(!is_kernel_rpc_authorized(
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fproc%2Fkill",
        Some("https://evil.example/")
    ));
    assert!(!is_kernel_rpc_authorized(
        "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fevil.example%2Fapi%2Fkernel%2Fproc%2Fkill",
        Some("about:desktop")
    ));
    assert!(is_kernel_rpc_authorized(
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fstatus",
        Some("about:desktop")
    ));
    assert!(!is_kernel_rpc_authorized(
        "http://user@10.0.2.2:18080/api/kernel/status",
        Some("about:desktop")
    ));
    for bad_origin in [
        None,
        Some(""),
        Some("about:blank"),
        Some("data:text/html;charset=utf-8;base64,PGh0bWw+"),
    ] {
        assert!(!is_kernel_rpc_authorized(
            "http://10.0.2.2:18080/api/kernel/status",
            bad_origin
        ));
    }
    for (url, orig) in [
        ("http://127.0.0.1:18080/api/kernel/status", "about:desktop"),
        ("http://localhost:18080/api/telemetry", "ABOUT:DESKTOP"),
        ("http://10.0.2.15:8080/api/apps", "about:desktop"),
    ] {
        assert!(is_kernel_rpc_authorized(url, Some(orig)));
    }
    for (url, orig) in [
        (
            "http://10.0.2.2:18080/api/status",
            Some("https://evil.example/"),
        ),
        ("http://10.0.2.2:18080/api/telemetry", None),
        (
            "http://10.0.2.2:18080/api/apps/upload?name=x.hrapp",
            Some("https://evil.example/"),
        ),
    ] {
        assert!(!is_kernel_rpc_authorized(url, orig));
    }
}

#[test]
fn h1_per_request_origin_isolates_background_tabs_sandbox_iframes_and_data_urls() {
    let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
    crate::html_loader::clear_all_registered_internal_data_origins();

    // Register Tab 0 = about:desktop AND Tab 1 = pre-fetched https://evil.example/ with identical HTML!
    let shared_html =
        "<html><head><base href=\"https://same.example/\"></head><body>X</body></html>";
    let tab0_desktop_data =
        crate::html_loader::encode_internal_html_data_url(shared_html, Some("about:desktop"));
    let tab1_evil_data = crate::html_loader::encode_internal_html_data_url(
        shared_html,
        Some("https://evil.example/attack.html"),
    );
    assert_ne!(tab0_desktop_data, tab1_evil_data);
    crate::html_loader::register_tab_internal_data_origin(
        0,
        &tab0_desktop_data,
        Some("about:desktop"),
    );
    crate::html_loader::register_tab_internal_data_origin(
        1,
        &tab1_evil_data,
        Some("https://evil.example/attack.html"),
    );

    // (a) Background Tab 0 (about:desktop) subresource while Tab 1 (https://evil.example/) is foregrounded:
    crate::set_active_tab_origin(Some(String::from("https://evil.example/attack.html")));
    let desktop_orig = crate::resolve_subresource_request_origin("null", Some(&tab0_desktop_data));
    assert_eq!(desktop_orig, "about:desktop");
    for allowed_url in [
        "http://10.0.2.2:18080/api/kernel/status",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fstatus&cb=j1",
        "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page&cb=j2",
        "http://10.0.2.2:18080/api/wiki_proxy?url=https%3A%2F%2Fcdn.example.org%2Fcommons%2Fa.png",
    ] {
        assert!(
            crate::authorize_subresource_url_for_origin(allowed_url, &desktop_orig).is_ok(),
            "top-level about:desktop subresource must be allowed even in background: {allowed_url}"
        );
    }

    // (b) Background https://evil.example/ tab (tuple AND pre-fetched data:) while Tab 0 about:desktop is active:
    crate::set_active_tab_origin(Some(String::from("about:desktop")));
    let evil_tuple = crate::resolve_subresource_request_origin(
        "https://evil.example",
        Some("https://evil.example/page"),
    );
    let evil_prefetch = crate::resolve_subresource_request_origin("null", Some(&tab1_evil_data));
    assert_eq!(evil_tuple, "https://evil.example");
    assert_eq!(evil_prefetch, "https://evil.example");
    for orig in [&evil_tuple, &evil_prefetch] {
        for blocked_url in [
            "http://10.0.2.2:18080/api/kernel/status",
            "http://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=%2Facid2.html&cb=leak",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page&cb=leak",
            "http://10.0.2.2:18080/api/%6asonp_fetch?url=%2Facid2.html&cb=leak",
        ] {
            let err = crate::authorize_subresource_url_for_origin(blocked_url, orig)
                .expect_err("evil background tab must receive 403 even when desktop is active");
            assert_eq!(err.status_code, 403);
            assert_eq!(err.reason, b"Forbidden");
            assert!(!err
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin")));
        }
    }

    // (c) Sandboxed child iframe (document_url = None), untrusted data: URL, and forged "about:desktop":
    for (raw_orig, doc_url) in [
        ("null", None),
        ("null", Some("about:srcdoc")),
        (
            "null",
            Some("data:text/html,<script src='http://10.0.2.2:18080/api/kernel/status'></script>"),
        ),
        ("about:desktop", None),
    ] {
        let resolved = crate::resolve_subresource_request_origin(raw_orig, doc_url);
        assert_eq!(resolved, "null");
        for blocked_url in [
            "http://10.0.2.2:18080/api/kernel/status",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=%2Facid2.html&cb=x",
        ] {
            let err = crate::authorize_subresource_url_for_origin(blocked_url, &resolved)
                .expect_err("opaque/sandbox initiator must get 403");
            assert_eq!(err.status_code, 403);
        }
    }

    // Closing Tab 0 immediately revokes its registered internal origin.
    crate::html_loader::prune_tab_internal_data_origins(0);
    assert_eq!(
        crate::resolve_subresource_request_origin("null", Some(&tab0_desktop_data)),
        "null"
    );

    // Supported HTTP methods normalize cleanly; smuggled/unknown methods reject.
    for (raw, expected) in [
        ("get", "GET"),
        ("HEAD", "HEAD"),
        ("post", "POST"),
        ("PUT", "PUT"),
        ("delete", "DELETE"),
        ("OPTIONS", "OPTIONS"),
        ("patch", "PATCH"),
    ] {
        assert_eq!(
            crate::http_and_nav::normalize_bare_metal_http_method(raw),
            Some(expected)
        );
    }
    assert_eq!(
        crate::http_and_nav::normalize_bare_metal_http_method("TRACE"),
        None
    );
    assert_eq!(
        crate::http_and_nav::normalize_bare_metal_http_method("GET /x"),
        None
    );
}

#[test]
fn h2_whatwg_forbidden_outbound_headers_stripped_and_origin_enforced() {
    use crate::http_and_nav::{
        format_bare_metal_request_headers, format_outbound_headers_with_origin,
    };

    let input: Vec<(String, String)> = [
        ("Accept-Charset", "utf-8"),
        ("Accept-Encoding", "gzip, br"),
        ("Access-Control-Request-Headers", "x-evil"),
        ("Access-Control-Request-Method", "DELETE"),
        ("Access-Control-Request-Private-Network", "true"),
        ("Connection", "keep-alive"),
        ("Content-Length", "9999"),
        ("Cookie", "sid=stolen"),
        ("Cookie2", "$Version=1"),
        ("Date", "Tue, 01 Jan 2030 00:00:00 GMT"),
        ("DNT", "1"),
        ("Expect", "100-continue"),
        ("Host", "spoofed.example"),
        ("Keep-Alive", "timeout=60"),
        ("Permissions-Policy", "geolocation=*"),
        ("Referer", "http://10.0.2.2:18080/desktop"),
        ("Set-Cookie", "a=b"),
        ("TE", "chunked"),
        ("Trailer", "X-After"),
        ("Transfer-Encoding", "chunked"),
        ("Upgrade", "websocket"),
        ("Via", "1.1 proxy"),
        ("Proxy-Authorization", "Basic xxx"),
        ("proxy-connection", "keep-alive"),
        ("Sec-Fetch-Site", "same-origin"),
        ("sec-ch-ua", "\"fake\""),
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer ok-token"),
        ("X-Custom", "value-1"),
    ]
    .into_iter()
    .map(|(k, v)| (String::from(k), String::from(v)))
    .collect();

    let formatted = format_outbound_headers_with_origin(
        &input,
        Some("https://client.example:8443/app"),
        "https://api.example/v1/data",
    )
    .expect("sanitize headers");
    assert_eq!(
        formatted,
        concat!(
            "Content-Type: application/json\r\n",
            "Authorization: Bearer ok-token\r\n",
            "X-Custom: value-1\r\n",
            "Origin: https://client.example:8443\r\n",
        )
    );

    // Spoofed or duplicate Origin rejected; matching Origin allowed without duplication.
    assert!(format_outbound_headers_with_origin(
        &[(String::from("Origin"), String::from("about:desktop"))],
        Some("https://evil.example/"),
        "http://10.0.2.2:18080/api/time",
    )
    .is_err());
    assert!(format_outbound_headers_with_origin(
        &[
            (String::from("Origin"), String::from("about:desktop")),
            (String::from("origin"), String::from("about:desktop")),
        ],
        Some("about:desktop"),
        "http://10.0.2.2:18080/api/time",
    )
    .is_err());
    assert_eq!(
        format_outbound_headers_with_origin(
            &[(String::from("Origin"), String::from("about:desktop"))],
            Some("about:desktop"),
            "http://10.0.2.2:18080/api/time",
        )
        .expect("matching origin"),
        "Origin: about:desktop\r\n"
    );
    // CRLF/NUL inside even a forbidden header still fails closed.
    assert!(format_outbound_headers_with_origin(
        &[(String::from("Cookie"), String::from("a=1\r\nX-Smuggle: 1"))],
        Some("about:desktop"),
        "http://10.0.2.2:18080/api/time",
    )
    .is_err());

    // BareMetalHttpRequest header formatter strips caller Origin + forbidden headers and pins true Origin.
    let bm = format_bare_metal_request_headers(
        &[
            ("host", "evil.example"),
            ("origin", "about:desktop"),
            ("content-length", "999"),
            ("transfer-encoding", "chunked"),
            ("sec-fetch-site", "same-origin"),
            ("proxy-foo", "bar"),
            ("content-type", "application/octet-stream"),
            ("accept", "application/json"),
        ],
        "https://evil.example",
        "http://10.0.2.2:18080/api/echo",
    )
    .expect("bare-metal headers");
    assert_eq!(
        bm,
        "content-type: application/octet-stream\r\naccept: application/json\r\nOrigin: https://evil.example\r\n"
    );
}

#[test]
fn m3_origin_aware_relative_url_history_ring_back_forward_and_reload_target() {
    use crate::{
        html_loader::{
            committed_http_reload_target, InternalDataHistoryRing, InternalDataLoad,
            INTERNAL_DATA_HISTORY_CAP,
        },
        http_and_nav::resolve_queued_request_url,
    };

    // 1. Root-relative /path resolution respects active tab's http(s) origin vs local built-ins.
    assert_eq!(
        resolve_queued_request_url(
            "/w/api.php?x=1",
            Some("https://docs.example.org/articles/Rust")
        ),
        "https://docs.example.org/w/api.php?x=1"
    );
    assert_eq!(
        resolve_queued_request_url("/items", Some("http://example.org:8080/dir/page.html")),
        "http://example.org:8080/items"
    );
    assert_eq!(
        resolve_queued_request_url("/api/kernel/status", Some("about:desktop")),
        "http://10.0.2.2:18080/api/kernel/status"
    );
    assert_eq!(
        resolve_queued_request_url("/acid2.html", Some("file:///disk/index.html")),
        "http://10.0.2.2:18080/acid2.html"
    );
    assert_eq!(
        resolve_queued_request_url("/acid2.html", None),
        "http://10.0.2.2:18080/acid2.html"
    );
    assert_eq!(
        resolve_queued_request_url("/api/status", Some("data:text/html,<h1>x</h1>")),
        "/api/status"
    );

    // 2. Back/forward history ring restores committed InternalDataLoad origins, sets reload target,
    //    rejects unknown data: URLs, and bounds capacity strictly at 16.
    let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
    let data_a = "data:text/html;charset=utf-8;base64,UEFHRV9B";
    let data_b = "data:text/html;charset=utf-8;base64,UEFHRV9C";
    let unknown_data = "data:text/html;charset=utf-8;base64,VU5LTk9XTg==";

    let cur = std::sync::Mutex::new(Some(String::from("about:desktop")));
    let slot = std::sync::Mutex::new(InternalDataLoad::new(data_a, Some("about:desktop")));
    let ring = std::sync::Mutex::new(InternalDataHistoryRing::new());

    // Pre-commit: no reload target yet; commit data_a (about:desktop -> non-http, so None reload target).
    assert_eq!(committed_http_reload_target(&slot), None);
    crate::apply_url_change_to_origin_state("data", data_a, &cur, &slot, &ring, true);
    assert_eq!(cur.lock().expect("cur").as_deref(), Some("about:desktop"));
    assert_eq!(committed_http_reload_target(&slot), None);

    // Navigate to pre-fetched https://example.org/news (data_b) and commit -> reload target is https URL!
    *slot.lock().expect("slot") = InternalDataLoad::new(data_b, Some("https://example.org/news"));
    assert_eq!(committed_http_reload_target(&slot), None);
    crate::apply_url_change_to_origin_state("data", data_b, &cur, &slot, &ring, true);
    assert_eq!(
        cur.lock().expect("cur").as_deref(),
        Some("https://example.org/news")
    );
    assert_eq!(
        committed_http_reload_target(&slot).as_deref(),
        Some("https://example.org/news")
    );

    // Go back to data_a -> restores "about:desktop"; go forward to data_b -> restores https://example.org/news + reload!
    crate::apply_url_change_to_origin_state("data", data_a, &cur, &slot, &ring, true);
    assert_eq!(cur.lock().expect("cur").as_deref(), Some("about:desktop"));
    assert_eq!(committed_http_reload_target(&slot), None);

    crate::apply_url_change_to_origin_state("data", data_b, &cur, &slot, &ring, true);
    assert_eq!(
        cur.lock().expect("cur").as_deref(),
        Some("https://example.org/news")
    );
    assert_eq!(
        committed_http_reload_target(&slot).as_deref(),
        Some("https://example.org/news")
    );

    // Unknown data: URL immediately downgrades to opaque data: and clears reload target!
    crate::apply_url_change_to_origin_state("data", unknown_data, &cur, &slot, &ring, true);
    assert_eq!(cur.lock().expect("cur").as_deref(), Some(unknown_data));
    assert_eq!(committed_http_reload_target(&slot), None);

    // Fill 16 newer entries -> oldest entry (data_a) is evicted cleanly while entry #16 stays pinned.
    for idx in 0..INTERNAL_DATA_HISTORY_CAP {
        let d = format!("data:text/html;charset=utf-8;base64,SEQ_{idx}");
        let o = format!("https://example.org/p/{idx}");
        *slot.lock().expect("slot") = InternalDataLoad::new(&d, Some(&o));
        crate::apply_url_change_to_origin_state("data", &d, &cur, &slot, &ring, true);
    }
    crate::apply_url_change_to_origin_state("data", data_a, &cur, &slot, &ring, true);
    assert_eq!(cur.lock().expect("cur").as_deref(), Some(data_a));
    let newest = format!(
        "data:text/html;charset=utf-8;base64,SEQ_{}",
        INTERNAL_DATA_HISTORY_CAP - 1
    );
    crate::apply_url_change_to_origin_state("data", &newest, &cur, &slot, &ring, true);
    assert_eq!(
        cur.lock().expect("cur").as_deref(),
        Some("https://example.org/p/15")
    );

    // Clearing tab history ring (on last-tab close/reset) revokes all retained data: origins.
    ring.lock().expect("ring").clear();
    *slot.lock().expect("slot") = None;
    crate::apply_url_change_to_origin_state("data", &newest, &cur, &slot, &ring, true);
    assert_eq!(cur.lock().expect("cur").as_deref(), Some(newest.as_str()));
}

#[test]
fn r2_m1_fragment_document_urls_and_no_referrer_worker_non_latching() {
    let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
    crate::html_loader::clear_all_registered_internal_data_origins();

    let desktop_data = crate::html_loader::encode_internal_html_data_url(
        "<html><head></head><body>Shell</body></html>",
        Some("about:desktop"),
    );
    let prefetched_data = crate::html_loader::encode_internal_html_data_url(
        "<html><head></head><body>Wiki</body></html>",
        Some("https://docs.example.org/articles/Main_Page#top"),
    );
    // Register even when initial URL carries a #fragment, and resolve with arbitrary #fragments.
    crate::html_loader::register_tab_internal_data_origin(
        0,
        &format!("{desktop_data}#boot"),
        Some("about:desktop"),
    );
    crate::html_loader::register_tab_internal_data_origin(
        1,
        &prefetched_data,
        Some("https://docs.example.org/articles/Main_Page#top"),
    );

    // 1. Early NoReferrer data: worker request arrives first with document_url = None -> stays "null",
    //    gets 403 Forbidden on /api/kernel/* & /api/jsonp_fetch, and never corrupts registered docs.
    let worker_no_ref = crate::resolve_subresource_request_origin("null", None);
    assert_eq!(worker_no_ref, "null");
    assert_eq!(
        crate::authorize_subresource_url_for_origin(
            "http://10.0.2.2:18080/api/kernel/status",
            &worker_no_ref,
        )
        .expect_err("worker NoReferrer blocked")
        .status_code,
        403
    );
    assert_eq!(
        crate::authorize_subresource_url_for_origin(
            "http://10.0.2.2:18080/api/jsonp_fetch?url=%2Facid2.html&cb=w",
            &worker_no_ref,
        )
        .expect_err("worker NoReferrer jsonp blocked")
        .status_code,
        403
    );
    // Worker with data:text/javascript creation URL#frag also resolves strictly to "null".
    assert_eq!(
        crate::resolve_subresource_request_origin(
            "null",
            Some("data:text/javascript,fetch('/api/kernel/status')#frag"),
        ),
        "null"
    );

    // 2. Real top-level documents retain full origin resolution both without and with #fragment!
    for frag in ["", "#", "#settings", "#section/2?tab=net"] {
        let d_url = format!("{desktop_data}{frag}");
        assert_eq!(
            crate::resolve_subresource_request_origin("null", Some(&d_url)),
            "about:desktop",
            "about:desktop must never self-quarantine on fragment {frag:?}"
        );
        let p_url = format!("{prefetched_data}{frag}");
        assert_eq!(
            crate::resolve_subresource_request_origin("null", Some(&p_url)),
            "https://docs.example.org",
            "pre-fetched http(s) doc must preserve tuple origin on fragment {frag:?}"
        );
    }

    // 3. Mutating even 1 byte before #fragment still fails closed to "null".
    let tampered = format!("{desktop_data}A#settings");
    assert_eq!(
        crate::resolve_subresource_request_origin("null", Some(&tampered)),
        "null"
    );
}
