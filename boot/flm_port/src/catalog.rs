//! Local checkpoint discovery and optional `flm-get` Hub search/download C-ABI for HR-OS.
//!
//! All JSON responses use strongly-typed `#[derive(Serialize)]` structs and fail loudly with
//! explicit [`FlmStatus`] codes when optional features are disabled or inputs are invalid.

use std::{
    fs,
    path::{Path, PathBuf},
    slice,
};

use serde::Serialize;

use crate::{
    DeviceSelectionOutcome, FlmStatus, active_hros_device, copy_str_to_c_buf, decode_utf8_arg,
};

const CONFIG_FILENAME: &str = "config.json";
const MODELS_SUBDIR: &str = "models";
const SAFETENSORS_EXT: &str = "safetensors";
const GGUF_EXT: &str = "gguf";
const MIB_BYTES: u64 = 1024 * 1024;
#[cfg(feature = "flm-get")]
const MAX_HUB_SEARCH_LIMIT: usize = 25;

/// Active compute backend descriptor serialized by [`hr_flm_status_json`].
#[derive(Debug, Clone, Serialize)]
pub struct FlmBackendStatus {
    pub available: bool,
    pub backend: &'static str,
    pub device_name: String,
    pub vram_mib: u64,
    pub storage_16bit: bool,
    pub shader_f16: bool,
    pub flm_get_enabled: bool,
    pub init_error: Option<String>,
}

/// Metadata for a single locally staged model directory.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalModelEntry {
    pub id: String,
    pub path: String,
    pub total_bytes: u64,
    pub has_config: bool,
    pub weight_format: &'static str,
}

/// Response envelope for [`hr_flm_list_models`].
#[derive(Debug, Clone, Serialize)]
pub struct LocalModelsResponse {
    pub root: String,
    pub models: Vec<LocalModelEntry>,
}

/// Response envelope for [`hr_flm_pull_model`].
#[derive(Debug, Clone, Serialize)]
pub struct PullModelResponse {
    pub ok: bool,
    pub local_path: String,
    pub selected_file: Option<String>,
    pub error: Option<String>,
}

/// Compact Hub search item returned by [`hr_flm_search_hub`].
#[derive(Debug, Clone, Serialize)]
pub struct HubSearchItem {
    pub id: String,
    pub downloads: u64,
    pub likes: u64,
    pub model_type: Option<String>,
}

/// Response envelope for [`hr_flm_search_hub`].
#[derive(Debug, Clone, Serialize)]
pub struct HubSearchResponse {
    pub ok: bool,
    pub query: String,
    pub items: Vec<HubSearchItem>,
    pub error: Option<String>,
}

fn inspect_model_dir(dir: &Path, label: String) -> Option<LocalModelEntry> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_err) => return None,
    };
    let mut has_config = false;
    let mut has_safetensors = false;
    let mut has_gguf = false;
    let mut total_bytes = 0u64;
    for item in entries {
        let entry = match item {
            Ok(e) => e,
            Err(_err) => continue,
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        match entry.metadata() {
            Ok(meta) => {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
            Err(_err) => continue,
        }
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        if name_str == CONFIG_FILENAME {
            has_config = true;
        }
        if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if ext.eq_ignore_ascii_case(SAFETENSORS_EXT) {
                has_safetensors = true;
            } else if ext.eq_ignore_ascii_case(GGUF_EXT) {
                has_gguf = true;
            }
        }
    }
    if !(has_safetensors || has_gguf) {
        return None;
    }
    let weight_format = if has_safetensors {
        SAFETENSORS_EXT
    } else {
        GGUF_EXT
    };
    Some(LocalModelEntry {
        id: label,
        path: dir.to_string_lossy().into_owned(),
        total_bytes,
        has_config,
        weight_format,
    })
}

/// Discovers local checkpoints at `root`, `root/<dir>`, and `root/models/<dir>`.
#[must_use]
pub fn list_local_models(root: &Path) -> Vec<LocalModelEntry> {
    let mut out = Vec::new();
    let root_label = match root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
    {
        Some(name) => name,
        None => "default".to_owned(),
    };
    if let Some(entry) = inspect_model_dir(root, root_label) {
        out.push(entry);
    }
    let mut scan_parents: Vec<PathBuf> = vec![root.to_path_buf()];
    let models_sub = root.join(MODELS_SUBDIR);
    if models_sub.is_dir() {
        scan_parents.push(models_sub);
    }
    for parent in scan_parents {
        let entries = match fs::read_dir(&parent) {
            Ok(rd) => rd,
            Err(_err) => continue,
        };
        let mut subdirs: Vec<PathBuf> = entries
            .filter_map(|res| match res {
                Ok(e) if e.path().is_dir() => Some(e.path()),
                _ => None,
            })
            .collect();
        subdirs.sort();
        for sub in subdirs {
            let Some(name) = sub.file_name().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            if name == MODELS_SUBDIR && parent == root {
                continue;
            }
            if let Some(entry) = inspect_model_dir(&sub, name)
                && !out.iter().any(|existing| existing.path == entry.path)
            {
                out.push(entry);
            }
        }
    }
    out
}

/// Returns the current HR-OS `ferrisLM` backend status struct.
#[must_use]
pub fn current_backend_status() -> FlmBackendStatus {
    let (_device, outcome) = active_hros_device();
    let flm_get_enabled = cfg!(feature = "flm-get");
    match outcome {
        DeviceSelectionOutcome::Venus(rep) => FlmBackendStatus {
            available: true,
            backend: "venus",
            device_name: rep.device_name.clone(),
            vram_mib: rep.vram_bytes / MIB_BYTES,
            storage_16bit: rep.storage_16bit_enabled,
            shader_f16: rep.shader_f16_enabled,
            flm_get_enabled,
            init_error: None,
        },
        DeviceSelectionOutcome::CpuFallback => FlmBackendStatus {
            available: true,
            backend: "cpu-simd",
            device_name: "HR-OS CPU SIMD".to_owned(),
            vram_mib: 0,
            storage_16bit: false,
            shader_f16: false,
            flm_get_enabled,
            init_error: None,
        },
        DeviceSelectionOutcome::VenusInitError(err) => FlmBackendStatus {
            available: true,
            backend: "cpu-fallback-after-venus-error",
            device_name: "HR-OS CPU SIMD".to_owned(),
            vram_mib: 0,
            storage_16bit: false,
            shader_f16: false,
            flm_get_enabled,
            init_error: Some(err.clone()),
        },
    }
}

fn write_json_response<T: Serialize>(val: &T, out_buf: &mut [u8]) -> isize {
    match serde_json::to_string(val) {
        Ok(json) => copy_str_to_c_buf(&json, out_buf),
        Err(_err) => FlmStatus::GenerationFailed as isize,
    }
}

/// Writes JSON [`FlmBackendStatus`] into `out_ptr..out_ptr+out_cap`.
///
/// # Safety
/// `out_ptr..out_ptr+out_cap` must be a valid, non-null writable buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_status_json(out_ptr: *mut u8, out_cap: usize) -> isize {
    if out_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    }
    // SAFETY: Caller guarantees `out_ptr..out_ptr+out_cap` is writable.
    let out_buf = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    write_json_response(&current_backend_status(), out_buf)
}

/// Lists local model directories under `root_ptr..root_ptr+root_len` as JSON [`LocalModelsResponse`].
///
/// # Safety
/// `root_ptr..root_ptr+root_len` must be valid UTF-8 and `out_ptr..out_ptr+out_cap` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_list_models(
    root_ptr: *const u8,
    root_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    if out_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    }
    // SAFETY: Caller guarantees `root_ptr..root_ptr+root_len` is valid and readable.
    let root_str =
        match unsafe { decode_utf8_arg(root_ptr, root_len, FlmStatus::InvalidModelDirUtf8) } {
            Ok(s) => s,
            Err(code) => return code as isize,
        };
    // SAFETY: Caller guarantees `out_ptr..out_ptr+out_cap` is writable.
    let out_buf = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    let resp = LocalModelsResponse {
        root: root_str.to_owned(),
        models: list_local_models(Path::new(root_str)),
    };
    write_json_response(&resp, out_buf)
}

/// Downloads a model repository via optional `flm-get` into `dest_dir`.
///
/// # Safety
/// All pointer/length pairs must be non-null and valid for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_pull_model(
    spec_ptr: *const u8,
    spec_len: usize,
    dest_dir_ptr: *const u8,
    dest_dir_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    if out_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    }
    // SAFETY: Caller guarantees `spec_ptr..spec_ptr+spec_len` is readable.
    let spec = match unsafe { decode_utf8_arg(spec_ptr, spec_len, FlmStatus::InvalidPromptUtf8) } {
        Ok(s) => s,
        Err(code) => return code as isize,
    };
    // SAFETY: Caller guarantees `dest_dir_ptr..dest_dir_ptr+dest_dir_len` is readable.
    let dest_dir = match unsafe {
        decode_utf8_arg(dest_dir_ptr, dest_dir_len, FlmStatus::InvalidModelDirUtf8)
    } {
        Ok(s) => s,
        Err(code) => return code as isize,
    };
    // SAFETY: Caller guarantees `out_ptr..out_ptr+out_cap` is writable.
    let out_buf = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    #[cfg(feature = "flm-get")]
    {
        match pull_model_sync(spec, Path::new(dest_dir)) {
            Ok(resp) => write_json_response(&resp, out_buf),
            Err(err) => {
                let resp = PullModelResponse {
                    ok: false,
                    local_path: String::new(),
                    selected_file: None,
                    error: Some(err),
                };
                let _written = write_json_response(&resp, out_buf);
                FlmStatus::HubError as isize
            }
        }
    }
    #[cfg(not(feature = "flm-get"))]
    {
        if spec.is_empty() && dest_dir.is_empty() {
            return FlmStatus::FeatureDisabled as isize;
        }
        let resp = PullModelResponse {
            ok: false,
            local_path: String::new(),
            selected_file: None,
            error: Some("optional flm-get feature is not enabled in this build".to_owned()),
        };
        let _written = write_json_response(&resp, out_buf);
        FlmStatus::FeatureDisabled as isize
    }
}

/// Searches the model Hub via optional `flm-get` and writes JSON [`HubSearchResponse`].
///
/// # Safety
/// `query_ptr..query_ptr+query_len` must be readable UTF-8 and `out_ptr..out_ptr+out_cap` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hr_flm_search_hub(
    query_ptr: *const u8,
    query_len: usize,
    limit: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    if out_ptr.is_null() {
        return FlmStatus::NullPointer as isize;
    }
    // SAFETY: Caller guarantees `query_ptr..query_ptr+query_len` is readable.
    let query = match unsafe { decode_utf8_arg(query_ptr, query_len, FlmStatus::InvalidPromptUtf8) }
    {
        Ok(s) => s,
        Err(code) => return code as isize,
    };
    // SAFETY: Caller guarantees `out_ptr..out_ptr+out_cap` is writable.
    let out_buf = unsafe { slice::from_raw_parts_mut(out_ptr, out_cap) };
    #[cfg(feature = "flm-get")]
    {
        let bounded = limit.clamp(1, MAX_HUB_SEARCH_LIMIT);
        match search_hub_sync(query, bounded) {
            Ok(resp) => write_json_response(&resp, out_buf),
            Err(err) => {
                let resp = HubSearchResponse {
                    ok: false,
                    query: query.to_owned(),
                    items: Vec::new(),
                    error: Some(err),
                };
                let _written = write_json_response(&resp, out_buf);
                FlmStatus::HubError as isize
            }
        }
    }
    #[cfg(not(feature = "flm-get"))]
    {
        let _unused_limit = limit;
        let resp = HubSearchResponse {
            ok: false,
            query: query.to_owned(),
            items: Vec::new(),
            error: Some("optional flm-get feature is not enabled in this build".to_owned()),
        };
        let _written = write_json_response(&resp, out_buf);
        FlmStatus::FeatureDisabled as isize
    }
}

#[cfg(feature = "flm-get")]
fn build_hub_client(endpoint_override: Option<&str>) -> flm_get::HubClient {
    let mut cfg = flm_get::HubClientConfig::default();
    if let Some(ep) = endpoint_override {
        cfg.endpoint_override = Some(ep.to_owned());
    }
    flm_get::HubClient::with_config(cfg)
}

#[cfg(feature = "flm-get")]
fn pull_model_sync(spec: &str, dest_dir: &Path) -> Result<PullModelResponse, String> {
    pull_model_with_endpoint(spec, dest_dir, None)
}

#[cfg(feature = "flm-get")]
pub(crate) fn pull_model_with_endpoint(
    spec: &str,
    dest_dir: &Path,
    endpoint_override: Option<&str>,
) -> Result<PullModelResponse, String> {
    let source = flm_get::types::HubSource::parse(spec).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    let client = build_hub_client(endpoint_override);
    let opts = flm_get::types::PullOptions::default();
    let (local_path, selected_gguf) = rt
        .block_on(client.pull(&source, &opts, dest_dir, |_progress| {}))
        .map_err(|e| e.to_string())?;
    Ok(PullModelResponse {
        ok: true,
        local_path: local_path.to_string_lossy().into_owned(),
        selected_file: selected_gguf.and_then(|s| s.model_files.into_iter().next().map(|e| e.path)),
        error: None,
    })
}

#[cfg(feature = "flm-get")]
fn search_hub_sync(query_str: &str, limit: usize) -> Result<HubSearchResponse, String> {
    search_hub_with_endpoint(query_str, limit, None)
}

#[cfg(feature = "flm-get")]
pub(crate) fn search_hub_with_endpoint(
    query_str: &str,
    limit: usize,
    endpoint_override: Option<&str>,
) -> Result<HubSearchResponse, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    let client = build_hub_client(endpoint_override);
    let mut query = flm_get::search::HubSearchQuery::new();
    query.search = Some(query_str.to_owned());
    query.limit = limit;
    let summaries = rt
        .block_on(client.search_models(&query))
        .map_err(|e| e.to_string())?;
    let items = summaries
        .into_iter()
        .map(|s| HubSearchItem {
            model_type: s.model_type(),
            id: s.repo_id,
            downloads: s.downloads,
            likes: s.likes,
        })
        .collect();
    Ok(HubSearchResponse {
        ok: true,
        query: query_str.to_owned(),
        items,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_status_and_list_models_c_abi_work() {
        let mut status_buf = [0u8; 512];
        // SAFETY: `status_buf` is valid and writable.
        let n = unsafe { hr_flm_status_json(status_buf.as_mut_ptr(), status_buf.len()) };
        assert!(n > 0, "expected positive status JSON length, got {n}");
        let status_str = core::str::from_utf8(&status_buf[..n as usize]).expect("utf8 status");
        assert!(status_str.contains("\"available\":true"));

        // SAFETY: Null output pointer must be rejected with `FlmStatus::NullPointer`.
        let null_rc = unsafe { hr_flm_status_json(core::ptr::null_mut(), 0) };
        assert_eq!(null_rc, FlmStatus::NullPointer as isize);

        let tmp = std::env::temp_dir().join("hros_flm_catalog_unit_test");
        if tmp.exists() {
            fs::remove_dir_all(&tmp).expect("remove stale temp dir");
        }
        let model_dir = tmp.join("models").join("tiny-test");
        fs::create_dir_all(&model_dir).expect("mkdir model_dir");
        fs::write(model_dir.join("config.json"), b"{}").expect("write config");
        fs::write(model_dir.join("model.safetensors"), b"01234567").expect("write weights");

        let found = list_local_models(&tmp);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "tiny-test");
        assert_eq!(found[0].weight_format, "safetensors");
        assert!(found[0].has_config);
        assert_eq!(found[0].total_bytes, 10);

        let root_str = tmp.to_string_lossy().into_owned();
        let mut list_buf = [0u8; 1024];
        // SAFETY: `root_str` and `list_buf` are valid for the duration of the call.
        let ln = unsafe {
            hr_flm_list_models(
                root_str.as_ptr(),
                root_str.len(),
                list_buf.as_mut_ptr(),
                list_buf.len(),
            )
        };
        assert!(ln > 0, "expected positive list JSON length, got {ln}");
        let list_str = core::str::from_utf8(&list_buf[..ln as usize]).expect("utf8 list");
        assert!(list_str.contains("tiny-test"));

        match fs::remove_dir_all(&tmp) {
            Ok(()) => {}
            Err(err) => panic!("failed to clean up temp dir: {err}"),
        }
    }

    #[cfg(feature = "flm-get")]
    #[test]
    fn catalog_flm_get_hermetic_http_search_and_pull_roundtrip() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
        };

        let cfg_bytes = br#"{"model_type":"llama","hidden_size":16}"#.to_vec();
        let st_hdr = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
        let mut st_bytes = Vec::with_capacity(8 + st_hdr.len() + 4);
        st_bytes.extend_from_slice(&(st_hdr.len() as u64).to_le_bytes());
        st_bytes.extend_from_slice(st_hdr);
        st_bytes.extend_from_slice(&1.0f32.to_le_bytes());

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock hub");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking mock hub");
        let addr = listener.local_addr().expect("mock hub addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let server_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("mock hub accept failed: {e}"),
                };
                stream
                    .set_nonblocking(false)
                    .expect("set blocking client stream");
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).expect("read mock hub req");
                if n == 0 {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first = match req_str.lines().next() {
                    Some(l) => l,
                    None => continue,
                };
                let (ctype, body): (&str, Vec<u8>) = if first
                    .contains("/api/models/hros-org/tiny-chat/tree/")
                {
                    let cfg_sha =
                        "066feace0aebf6a7a35aa402623a07f1883080e25fcbc6f0f1b94c41c8bf27df";
                    let st_sha = "79704046079abf4a598ac667f78c51c2adcf0b1f08a718c3468a07b9941cb658";
                    let tree = format!(
                        r#"[{{"type":"file","path":"config.json","size":{},"lfs":{{"oid":"{cfg_sha}","size":{}}}}},{{"type":"file","path":"model.safetensors","size":{},"lfs":{{"oid":"{st_sha}","size":{}}}}}]"#,
                        cfg_bytes.len(),
                        cfg_bytes.len(),
                        st_bytes.len(),
                        st_bytes.len()
                    );
                    ("application/json", tree.into_bytes())
                } else if first.contains("/api/models?") || first.contains("GET /api/models ") {
                    let list = r#"[{"id":"hros-org/tiny-chat","downloads":128,"likes":19,"tags":["safetensors"],"config":{"model_type":"llama"},"safetensors":{"total":1}}]"#;
                    ("application/json", list.as_bytes().to_vec())
                } else if first.contains("/resolve/") && first.contains("config.json") {
                    ("application/json", cfg_bytes.clone())
                } else if first.contains("/resolve/") && first.contains("model.safetensors") {
                    ("application/octet-stream", st_bytes.clone())
                } else {
                    let nf = b"not found";
                    let hdr = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        nf.len()
                    );
                    stream.write_all(hdr.as_bytes()).expect("write 404 hdr");
                    stream.write_all(nf).expect("write 404 body");
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(hdr.as_bytes()).expect("write 200 hdr");
                stream.write_all(&body).expect("write 200 body");
            }
        });

        let base_url = format!("http://{addr}");
        let search_resp =
            search_hub_with_endpoint("tiny", 5, Some(&base_url)).expect("hermetic flm-get search");
        assert!(search_resp.ok);
        assert!(
            search_resp
                .items
                .iter()
                .any(|i| i.id == "hros-org/tiny-chat"),
            "items: {:?}",
            search_resp.items
        );

        let dest = std::env::temp_dir().join("hros_flm_get_pull_unit_test");
        if dest.exists() {
            fs::remove_dir_all(&dest).expect("clean stale pull dir");
        }
        fs::create_dir_all(&dest).expect("create pull dir");
        let pull_resp = pull_model_with_endpoint("hros-org/tiny-chat", &dest, Some(&base_url))
            .expect("hermetic flm-get pull");
        assert!(pull_resp.ok);
        assert!(
            Path::new(&pull_resp.local_path)
                .join("model.safetensors")
                .is_file()
        );

        let discovered = list_local_models(&dest);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].weight_format, "safetensors");
        assert!(discovered[0].has_config);

        stop.store(true, Ordering::Release);
        server_thread.join().expect("join mock hub thread");
        fs::remove_dir_all(&dest).expect("clean pull dir");
    }

    #[cfg(not(feature = "flm-get"))]
    #[test]
    fn catalog_hub_endpoints_report_feature_disabled_without_flm_get() {
        let mut buf = [0u8; 512];
        let spec = b"owner/model";
        let dest = b"/tmp/models";
        // SAFETY: All slices are valid and live during the call.
        let pull_rc = unsafe {
            hr_flm_pull_model(
                spec.as_ptr(),
                spec.len(),
                dest.as_ptr(),
                dest.len(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(pull_rc, FlmStatus::FeatureDisabled as isize);

        let q = b"qwen";
        // SAFETY: All slices are valid and live during the call.
        let search_rc =
            unsafe { hr_flm_search_hub(q.as_ptr(), q.len(), 5, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(search_rc, FlmStatus::FeatureDisabled as isize);
    }
}
