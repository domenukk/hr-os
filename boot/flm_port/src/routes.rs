//! Persistent `Engine` session cache and `HTTP/1.1` JSON route dispatcher for
//! `/api/kernel/app/flm-chat/*`.
//!
//! Used by the optional `#[cfg(feature = "flm")]` bridge in `boot/servo_port/src/flm_routes.rs`
//! and by the native Ring-3 `flm_user.elf` entrypoint with zero `serde_json::Value` usage.

use std::{
    path::{Path, PathBuf},
    slice, str,
    sync::{Arc, Mutex, OnceLock},
};

use serde::{Deserialize, Serialize};

use crate::{
    FlmStatus, active_hros_device,
    catalog::{
        FlmBackendStatus, HubSearchResponse, LocalModelsResponse, PullModelResponse,
        current_backend_status, list_local_models,
    },
    copy_str_to_c_buf, decode_utf8_arg,
    session::{ManagedChatSession, StreamStepOutcome, TurnStartParams},
};

pub const FLM_APP_API_PREFIX: &str = "/api/kernel/app/flm-chat";
const DEFAULT_MODELS_ROOT: &str = "/mnt/exfat";
const DEFAULT_PULL_DEST: &str = "/mnt/exfat/models";
const DEFAULT_MAX_TOKENS: usize = 64;
const MAX_ALLOWED_TOKENS: usize = 512;
const DEFAULT_STREAM_STEP_TOKENS: usize = 4;
const DEFAULT_SEARCH_LIMIT: usize = 12;
const HR_PING_PROBE_A: i64 = 40;
const HR_PING_PROBE_B: i64 = 2;

unsafe extern "C" {
    fn hr_chat_ping(a: i64, b: i64) -> i64;
    fn hr_chat_bump_turn(current: i64, delta: i64) -> i64;
}

static SESSION_CACHE: OnceLock<Mutex<Option<ManagedChatSession>>> = OnceLock::new();

fn session_mutex() -> &'static Mutex<Option<ManagedChatSession>> {
    SESSION_CACHE.get_or_init(|| Mutex::new(None))
}

struct SessionSnapshot {
    loaded_model: Option<String>,
    turns: u64,
    kv_tokens: usize,
    streaming: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlmSessionStatusResponse {
    #[serde(flatten)]
    pub status: FlmBackendStatus,
    pub loaded_model: Option<String>,
    pub turns: u64,
    pub kv_tokens: usize,
    pub streaming: bool,
    pub hr_backend_ping: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenerateHttpRequest {
    pub model_dir: Option<String>,
    pub prompt: String,
    pub max_tokens: Option<usize>,
    pub greedy: Option<bool>,
    pub reset: Option<bool>,
    pub raw: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerateHttpResponse {
    pub ok: bool,
    pub text: String,
    pub turn: u64,
    pub kv_cached_tokens: usize,
    pub model_dir: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StreamStartHttpRequest {
    pub model_dir: Option<String>,
    pub prompt: String,
    pub max_tokens: Option<usize>,
    pub step_tokens: Option<usize>,
    pub greedy: Option<bool>,
    pub reset: Option<bool>,
    pub raw: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StreamStepHttpRequest {
    pub step_tokens: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamHttpResponse {
    pub ok: bool,
    pub delta: String,
    pub text: String,
    pub done: bool,
    pub cancelled: bool,
    pub turn: u64,
    pub kv_cached_tokens: usize,
    pub model_dir: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetHttpResponse {
    pub ok: bool,
    pub turns: u64,
    pub kv_tokens: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchHttpRequest {
    pub query: String,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PullHttpRequest {
    pub spec: String,
    pub dest_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ErrorHttpResponse {
    ok: bool,
    error: String,
}

fn is_local_gateway_authority(authority: &str) -> bool {
    matches!(
        authority,
        "10.0.2.2:18080"
            | "127.0.0.1:18080"
            | "localhost:18080"
            | "[::1]:18080"
            | "10.0.2.2"
            | "127.0.0.1"
            | "localhost"
            | "[::1]"
    )
}

/// Extracts the normalized request path (without scheme/authority/query/fragment) if it lies
/// strictly inside [`FLM_APP_API_PREFIX`] on a relative path or local gateway authority.
#[must_use]
pub fn extract_flm_route_path(url_or_path: &str) -> Option<&str> {
    if url_or_path.is_empty() || url_or_path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let path_and_query = match url_or_path.split_once("://") {
        Some((scheme, after_scheme)) if !scheme.contains(['/', '?', '#']) => {
            if !scheme.eq_ignore_ascii_case("http") {
                return None;
            }
            let slash = after_scheme.find('/')?;
            if !is_local_gateway_authority(&after_scheme[..slash]) {
                return None;
            }
            &after_scheme[slash..]
        }
        _ => url_or_path,
    };
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .filter(|p| !p.is_empty())?;
    if path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(';')
        || path.contains('%')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return None;
    }
    if path == FLM_APP_API_PREFIX {
        Some("")
    } else {
        path.strip_prefix("/api/kernel/app/flm-chat/")
    }
}

fn is_safe_model_path(raw: &str) -> bool {
    !raw.is_empty()
        && raw.starts_with('/')
        && !raw.contains("..")
        && !raw.contains('\0')
        && !raw.contains('\\')
}

fn format_http_json<T: Serialize>(status_code: u16, reason: &str, payload: &T) -> String {
    let body = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(err) => format!(r#"{{"ok":false,"error":"serialize failed: {err}"}}"#),
    };
    format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn error_response(status_code: u16, reason: &str, message: impl Into<String>) -> String {
    format_http_json(
        status_code,
        reason,
        &ErrorHttpResponse {
            ok: false,
            error: message.into(),
        },
    )
}

fn ensure_loaded_session<'a>(
    guard: &'a mut Option<ManagedChatSession>,
    model_dir_str: &str,
) -> Result<&'a mut ManagedChatSession, String> {
    let target_path = PathBuf::from(model_dir_str);
    let needs_reload = match guard.as_ref() {
        Some(s) => s.model_dir != target_path,
        None => true,
    };
    if needs_reload {
        let (device, _outcome) = active_hros_device();
        let fresh = ManagedChatSession::load(Arc::clone(device), target_path)?;
        *guard = Some(fresh);
    }
    guard
        .as_mut()
        .ok_or_else(|| "session unavailable".to_owned())
}

fn stream_outcome_response(model_dir: &str, out: StreamStepOutcome) -> String {
    format_http_json(
        200,
        "OK",
        &StreamHttpResponse {
            ok: true,
            delta: out.delta,
            text: out.full_text,
            done: out.done,
            cancelled: out.cancelled,
            turn: out.turn,
            kv_cached_tokens: out.kv_cached_tokens,
            model_dir: model_dir.to_owned(),
            error: None,
        },
    )
}

fn handle_generate(body: &[u8]) -> String {
    let req: GenerateHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return error_response(400, "Bad Request", format!("invalid JSON: {err}")),
    };
    let model_dir_str = match req.model_dir.as_deref() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => DEFAULT_MODELS_ROOT,
    };
    if !is_safe_model_path(model_dir_str) {
        return error_response(400, "Bad Request", "invalid model_dir path");
    }
    let max_tokens = match req.max_tokens {
        Some(n) => n.clamp(1, MAX_ALLOWED_TOKENS),
        None => DEFAULT_MAX_TOKENS,
    };
    let greedy = !matches!(req.greedy, Some(false));
    let raw = matches!(req.raw, Some(true));

    let mut guard = match session_mutex().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let session = match ensure_loaded_session(&mut guard, model_dir_str) {
        Ok(s) => s,
        Err(err) => {
            return format_http_json(
                500,
                "Internal Server Error",
                &GenerateHttpResponse {
                    ok: false,
                    text: String::new(),
                    turn: 0,
                    kv_cached_tokens: 0,
                    model_dir: model_dir_str.to_owned(),
                    error: Some(err),
                },
            );
        }
    };
    if matches!(req.reset, Some(true))
        && let Err(err) = session.reset()
    {
        return error_response(500, "Internal Server Error", err);
    }
    let kv_cached_tokens = match session.start_turn(TurnStartParams {
        prompt: &req.prompt,
        max_tokens,
        greedy,
        raw,
    }) {
        Ok(n) => n,
        Err(err) => {
            return format_http_json(
                500,
                "Internal Server Error",
                &GenerateHttpResponse {
                    ok: false,
                    text: String::new(),
                    turn: session.turns,
                    kv_cached_tokens: 0,
                    model_dir: model_dir_str.to_owned(),
                    error: Some(err),
                },
            );
        }
    };
    match session.step_stream(max_tokens, hr_chat_bump_turn) {
        Ok(out) => format_http_json(
            200,
            "OK",
            &GenerateHttpResponse {
                ok: true,
                text: out.full_text,
                turn: out.turn,
                kv_cached_tokens,
                model_dir: model_dir_str.to_owned(),
                error: None,
            },
        ),
        Err(err) => format_http_json(
            500,
            "Internal Server Error",
            &GenerateHttpResponse {
                ok: false,
                text: String::new(),
                turn: session.turns,
                kv_cached_tokens,
                model_dir: model_dir_str.to_owned(),
                error: Some(format!("generation failed: {err}")),
            },
        ),
    }
}

fn handle_stream_start(body: &[u8]) -> String {
    let req: StreamStartHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return error_response(400, "Bad Request", format!("invalid JSON: {err}")),
    };
    let model_dir_str = match req.model_dir.as_deref() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => DEFAULT_MODELS_ROOT,
    };
    if !is_safe_model_path(model_dir_str) {
        return error_response(400, "Bad Request", "invalid model_dir path");
    }
    let max_tokens = match req.max_tokens {
        Some(n) => n.clamp(1, MAX_ALLOWED_TOKENS),
        None => DEFAULT_MAX_TOKENS,
    };
    let step_tokens = match req.step_tokens {
        Some(n) => n,
        None => DEFAULT_STREAM_STEP_TOKENS,
    }
    .clamp(1, max_tokens);
    let greedy = !matches!(req.greedy, Some(false));
    let raw = matches!(req.raw, Some(true));

    let mut guard = match session_mutex().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let session = match ensure_loaded_session(&mut guard, model_dir_str) {
        Ok(s) => s,
        Err(err) => return error_response(500, "Internal Server Error", err),
    };
    if matches!(req.reset, Some(true))
        && let Err(err) = session.reset()
    {
        return error_response(500, "Internal Server Error", err);
    }
    if let Err(err) = session.start_turn(TurnStartParams {
        prompt: &req.prompt,
        max_tokens,
        greedy,
        raw,
    }) {
        return error_response(500, "Internal Server Error", err);
    }
    match session.step_stream(step_tokens, hr_chat_bump_turn) {
        Ok(out) => stream_outcome_response(model_dir_str, out),
        Err(err) => error_response(500, "Internal Server Error", err),
    }
}

fn handle_stream_step(body: &[u8]) -> String {
    let step_tokens = if body.is_empty() {
        DEFAULT_STREAM_STEP_TOKENS
    } else {
        match serde_json::from_slice::<StreamStepHttpRequest>(body) {
            Ok(r) => match r.step_tokens {
                Some(n) => n,
                None => DEFAULT_STREAM_STEP_TOKENS,
            }
            .clamp(1, MAX_ALLOWED_TOKENS),
            Err(err) => return error_response(400, "Bad Request", format!("invalid JSON: {err}")),
        }
    };
    let mut guard = match session_mutex().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(session) = guard.as_mut() else {
        return error_response(404, "Not Found", "no loaded model session");
    };
    let model_dir = session.model_dir.to_string_lossy().into_owned();
    match session.step_stream(step_tokens, hr_chat_bump_turn) {
        Ok(out) => stream_outcome_response(&model_dir, out),
        Err(err) => error_response(409, "Conflict", err),
    }
}

fn handle_cancel() -> String {
    let mut guard = match session_mutex().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(session) = guard.as_mut() else {
        return format_http_json(
            200,
            "OK",
            &StreamHttpResponse {
                ok: true,
                delta: String::new(),
                text: String::new(),
                done: true,
                cancelled: true,
                turn: 0,
                kv_cached_tokens: 0,
                model_dir: String::new(),
                error: None,
            },
        );
    };
    let model_dir = session.model_dir.to_string_lossy().into_owned();
    let out = session.cancel_stream();
    stream_outcome_response(&model_dir, out)
}

fn handle_reset() -> String {
    let mut guard = match session_mutex().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(session) = guard.as_mut()
        && let Err(err) = session.reset()
    {
        return error_response(500, "Internal Server Error", err);
    }
    format_http_json(
        200,
        "OK",
        &ResetHttpResponse {
            ok: true,
            turns: 0,
            kv_tokens: 0,
        },
    )
}

fn handle_search(body: &[u8]) -> String {
    let req: SearchHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return error_response(400, "Bad Request", format!("invalid JSON: {err}")),
    };
    let limit = match req.limit {
        Some(n) => n,
        None => DEFAULT_SEARCH_LIMIT,
    };
    let mut json_buf = vec![0u8; 32 * 1024];
    // SAFETY: `req.query` and `json_buf` are valid for the duration of the synchronous call.
    let rc = unsafe {
        crate::catalog::hr_flm_search_hub(
            req.query.as_ptr(),
            req.query.len(),
            limit,
            json_buf.as_mut_ptr(),
            json_buf.len(),
        )
    };
    if rc >= 0 {
        let slice = &json_buf[..rc as usize];
        let body_str = match str::from_utf8(slice) {
            Ok(s) => s,
            Err(err) => {
                return error_response(
                    500,
                    "Internal Server Error",
                    format!("invalid UTF-8: {err}"),
                );
            }
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        )
    } else if rc == FlmStatus::FeatureDisabled as isize {
        format_http_json(
            501,
            "Not Implemented",
            &HubSearchResponse {
                ok: false,
                query: req.query,
                items: Vec::new(),
                error: Some("optional flm-get feature is not enabled in this build".to_owned()),
            },
        )
    } else {
        error_response(502, "Bad Gateway", "Hub search failed")
    }
}

fn handle_pull(body: &[u8]) -> String {
    let req: PullHttpRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return error_response(400, "Bad Request", format!("invalid JSON: {err}")),
    };
    let dest = match req.dest_dir.as_deref() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => DEFAULT_PULL_DEST,
    };
    if !is_safe_model_path(dest) {
        return error_response(400, "Bad Request", "invalid dest_dir path");
    }
    let mut json_buf = vec![0u8; 8 * 1024];
    // SAFETY: `req.spec`, `dest`, and `json_buf` are valid for the duration of the synchronous call.
    let rc = unsafe {
        crate::catalog::hr_flm_pull_model(
            req.spec.as_ptr(),
            req.spec.len(),
            dest.as_ptr(),
            dest.len(),
            json_buf.as_mut_ptr(),
            json_buf.len(),
        )
    };
    if rc >= 0 {
        let slice = &json_buf[..rc as usize];
        let body_str = match str::from_utf8(slice) {
            Ok(s) => s,
            Err(err) => {
                return error_response(
                    500,
                    "Internal Server Error",
                    format!("invalid UTF-8: {err}"),
                );
            }
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        )
    } else if rc == FlmStatus::FeatureDisabled as isize {
        format_http_json(
            501,
            "Not Implemented",
            &PullModelResponse {
                ok: false,
                local_path: String::new(),
                selected_file: None,
                error: Some("optional flm-get feature is not enabled in this build".to_owned()),
            },
        )
    } else {
        error_response(502, "Bad Gateway", "Hub pull failed")
    }
}

/// Dispatches a local `/api/kernel/app/flm-chat/*` HTTP request and returns a full `HTTP/1.1`
/// response string. Returns `None` if `url_or_path` does not target `/api/kernel/app/flm-chat`.
#[must_use]
pub fn dispatch_flm_http(method: &str, url_or_path: &str, body: &[u8]) -> Option<String> {
    let sub = extract_flm_route_path(url_or_path)?;
    let is_get = method.eq_ignore_ascii_case("GET");
    let is_post = method.eq_ignore_ascii_case("POST");
    let resp = match sub {
        "status" => {
            if !is_get {
                error_response(405, "Method Not Allowed", "expected GET")
            } else {
                let status = current_backend_status();
                let snap = {
                    let guard = match session_mutex().lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    match guard.as_ref() {
                        Some(s) => SessionSnapshot {
                            loaded_model: Some(s.model_dir.to_string_lossy().into_owned()),
                            turns: s.turns,
                            kv_tokens: s.kv_token_count(),
                            streaming: s.is_streaming(),
                        },
                        None => SessionSnapshot {
                            loaded_model: None,
                            turns: 0,
                            kv_tokens: 0,
                            streaming: false,
                        },
                    }
                };
                // SAFETY: `hr_chat_ping` is compiled directly from `flm_chat_backend.hr` into `libflm_chat_hr.a`.
                let hr_backend_ping = unsafe { hr_chat_ping(HR_PING_PROBE_A, HR_PING_PROBE_B) };
                format_http_json(
                    200,
                    "OK",
                    &FlmSessionStatusResponse {
                        status,
                        loaded_model: snap.loaded_model,
                        turns: snap.turns,
                        kv_tokens: snap.kv_tokens,
                        streaming: snap.streaming,
                        hr_backend_ping,
                    },
                )
            }
        }
        "models" => {
            if !is_get {
                error_response(405, "Method Not Allowed", "expected GET")
            } else {
                format_http_json(
                    200,
                    "OK",
                    &LocalModelsResponse {
                        root: DEFAULT_MODELS_ROOT.to_owned(),
                        models: list_local_models(Path::new(DEFAULT_MODELS_ROOT)),
                    },
                )
            }
        }
        "generate" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_generate(body)
            }
        }
        "reset" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_reset()
            }
        }
        "stream/start" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_stream_start(body)
            }
        }
        "stream/step" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_stream_step(body)
            }
        }
        "cancel" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_cancel()
            }
        }
        "search" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_search(body)
            }
        }
        "pull" => {
            if !is_post {
                error_response(405, "Method Not Allowed", "expected POST")
            } else {
                handle_pull(body)
            }
        }
        _ => error_response(404, "Not Found", "unknown flm-chat route"),
    };
    Some(resp)
}

/// C-ABI bridge for dispatching `/api/kernel/app/flm-chat/*` HTTP requests into `out_ptr`.
///
/// Returns:
/// - `> 0`: number of `HTTP/1.1` response bytes written into `out_ptr`
/// - `0`: `url_or_path` does not target `/api/kernel/app/flm-chat`
/// - `< 0`: negative [`FlmStatus`] error code
///
/// # Safety
/// All non-empty pointer/length slices and `out_ptr..out_ptr+out_cap` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_dispatch_http(
    method_ptr: *const u8,
    method_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    if out_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    }
    // SAFETY: Caller guarantees `method_ptr..method_ptr+method_len` is readable.
    let method =
        match unsafe { decode_utf8_arg(method_ptr, method_len, FlmStatus::InvalidPromptUtf8) } {
            Ok(s) => s,
            Err(code) => return code as isize,
        };
    // SAFETY: Caller guarantees `url_ptr..url_ptr+url_len` is readable.
    let url = match unsafe { decode_utf8_arg(url_ptr, url_len, FlmStatus::InvalidPromptUtf8) } {
        Ok(s) => s,
        Err(code) => return code as isize,
    };
    let body = if body_len == 0 {
        &[]
    } else if body_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    } else {
        // SAFETY: Caller guarantees `body_ptr..body_ptr+body_len` is readable.
        unsafe { slice::from_raw_parts(body_ptr, body_len) }
    };
    let Some(resp) = dispatch_flm_http(method, url, body) else {
        return 0;
    };
    // SAFETY: Caller guarantees `out_ptr..out_ptr+out_cap` is writable.
    let out_buf = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    copy_str_to_c_buf(&resp, out_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_extraction_scopes_strictly_to_flm_chat() {
        assert_eq!(
            extract_flm_route_path("http://10.0.2.2:18080/api/kernel/app/flm-chat/status"),
            Some("status")
        );
        assert_eq!(
            extract_flm_route_path("/api/kernel/app/flm-chat/generate?foo=1"),
            Some("generate")
        );
        assert_eq!(extract_flm_route_path("/api/kernel/proc/kill"), None);
        assert_eq!(
            extract_flm_route_path("/api/kernel/app/flm-chat-other/status"),
            None
        );
        assert_eq!(
            extract_flm_route_path("/api/kernel/app/flm-chat/../../proc/kill"),
            None
        );
        assert_eq!(
            extract_flm_route_path("/api/kernel/app/flm-chat/%2E%2E/proc/kill"),
            None
        );
        assert_eq!(
            extract_flm_route_path("http://evil.example/api/kernel/app/flm-chat/status"),
            None
        );
        assert_eq!(
            extract_flm_route_path("http://user@10.0.2.2:18080/api/kernel/app/flm-chat/status"),
            None
        );
        assert_eq!(
            extract_flm_route_path("https://10.0.2.2:18080/api/kernel/app/flm-chat/status"),
            None
        );
        assert_eq!(
            extract_flm_route_path("//10.0.2.2:18080/api/kernel/app/flm-chat/status"),
            None
        );
        assert_eq!(
            extract_flm_route_path("/api/kernel/app/flm-chat/status\r\nX-Evil:1"),
            None
        );
    }

    #[test]
    fn dispatch_http_handles_status_models_methods_and_traversal() {
        let st = dispatch_flm_http("GET", "/api/kernel/app/flm-chat/status", b"")
            .expect("status matched");
        assert!(st.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(st.contains("\"available\":true"));
        assert!(st.contains("\"hr_backend_ping\":43"));

        let wrong_method = dispatch_flm_http("POST", "/api/kernel/app/flm-chat/status", b"")
            .expect("method matched");
        assert!(wrong_method.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        let bad_dir = dispatch_flm_http(
            "POST",
            "/api/kernel/app/flm-chat/generate",
            br#"{"model_dir":"../etc","prompt":"hi"}"#,
        )
        .expect("generate matched");
        assert!(bad_dir.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let not_found = dispatch_flm_http("GET", "/api/kernel/app/flm-chat/unknown", b"")
            .expect("prefix matched");
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));

        assert!(dispatch_flm_http("GET", "/api/kernel/status", b"").is_none());
    }

    fn extract_json_body(http_resp: &str) -> &str {
        http_resp
            .split_once("\r\n\r\n")
            .map_or(http_resp, |(_hdrs, body)| body)
    }

    #[test]
    fn stateful_multiturn_kv_reuse_streaming_cancel_and_reset_work() {
        let model_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../edge0-rs/models/flm-tiny")
            .canonicalize()
            .expect("flm-tiny fixture");
        let dir_str = model_dir.to_string_lossy().into_owned();

        let rst0 =
            dispatch_flm_http("POST", "/api/kernel/app/flm-chat/reset", b"").expect("reset route");
        assert!(rst0.starts_with("HTTP/1.1 200 OK\r\n"));

        let turn1_body =
            format!(r#"{{"model_dir":"{dir_str}","prompt":"hello","max_tokens":3,"greedy":true}}"#);
        let r1 = dispatch_flm_http(
            "POST",
            "/api/kernel/app/flm-chat/generate",
            turn1_body.as_bytes(),
        )
        .expect("turn 1");
        let g1: GenerateHttpResponse =
            serde_json::from_str(extract_json_body(&r1)).expect("turn 1 json");
        assert!(g1.ok, "turn 1 failed: {g1:?}");
        assert_eq!(g1.turn, 1);
        assert_eq!(g1.kv_cached_tokens, 0);

        let turn2_body = format!(
            r#"{{"model_dir":"{dir_str}","prompt":"follow up","max_tokens":3,"greedy":true}}"#
        );
        let r2 = dispatch_flm_http(
            "POST",
            "/api/kernel/app/flm-chat/generate",
            turn2_body.as_bytes(),
        )
        .expect("turn 2");
        let g2: GenerateHttpResponse =
            serde_json::from_str(extract_json_body(&r2)).expect("turn 2 json");
        assert!(g2.ok, "turn 2 failed: {g2:?}");
        assert_eq!(g2.turn, 2);
        assert!(
            g2.kv_cached_tokens > 0,
            "expected multi-turn KV cache reuse on turn 2, got 0"
        );

        let stream_start_body = format!(
            r#"{{"model_dir":"{dir_str}","prompt":"stream test","max_tokens":8,"step_tokens":2,"greedy":true}}"#
        );
        let s1 = dispatch_flm_http(
            "POST",
            "/api/kernel/app/flm-chat/stream/start",
            stream_start_body.as_bytes(),
        )
        .expect("stream start");
        let sr1: StreamHttpResponse =
            serde_json::from_str(extract_json_body(&s1)).expect("stream start json");
        assert!(sr1.ok);
        assert!(sr1.kv_cached_tokens > g2.kv_cached_tokens);
        if !sr1.done {
            let s2 = dispatch_flm_http(
                "POST",
                "/api/kernel/app/flm-chat/stream/step",
                br#"{"step_tokens":2}"#,
            )
            .expect("stream step");
            let sr2: StreamHttpResponse =
                serde_json::from_str(extract_json_body(&s2)).expect("stream step json");
            assert!(sr2.ok);

            let c =
                dispatch_flm_http("POST", "/api/kernel/app/flm-chat/cancel", b"").expect("cancel");
            let cr: StreamHttpResponse =
                serde_json::from_str(extract_json_body(&c)).expect("cancel json");
            assert!(cr.ok);
            assert!(cr.done);
            assert!(cr.cancelled);
        }

        let rst1 = dispatch_flm_http("POST", "/api/kernel/app/flm-chat/reset", b"")
            .expect("reset after stream");
        let rr1: ResetHttpResponse =
            serde_json::from_str(extract_json_body(&rst1)).expect("reset json");
        assert!(rr1.ok);
        assert_eq!(rr1.turns, 0);
        assert_eq!(rr1.kv_tokens, 0);
    }
}
