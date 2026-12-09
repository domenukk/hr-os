//! Compact `hros:` internal document protocol handler for bare-metal Servo.
//!
//! Serves embedder-staged HTML documents (such as the 1.5 MiB Cobalt desktop shell)
//! under short opaque `hros:doc-<seq>-<token>` URLs (~46 bytes) instead of 2 MiB
//! `data:text/html;charset=utf-8;base64,...` URLs, eliminating multi-megabyte URL
//! cloning across Servo's parser, layout, profiler metadata, and IPC paths while
//! preserving opaque-origin isolation (`is_fetchable() == false`, top-level only).

use std::{
    collections::{hash_map::RandomState, VecDeque},
    hash::BuildHasher,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
#[cfg(not(test))]
use std::{future::Future, pin::Pin};

#[cfg(not(test))]
use servo::protocol_handler::{
    DoneChannel, FetchContext, HttpStatus, NetworkError, ProtocolHandler, Request,
    ResourceFetchTiming, Response, ResponseBody,
};

pub(crate) const INTERNAL_DOC_SCHEME: &str = "hros";
pub(crate) const INTERNAL_DOC_URL_PREFIX: &str = "hros:";
const MAX_STAGED_INTERNAL_DOCS: usize = 16;

struct StagedInternalDocument {
    doc_url: String,
    html_bytes: Arc<[u8]>,
}

static STAGED_INTERNAL_DOCS: OnceLock<Mutex<VecDeque<StagedInternalDocument>>> = OnceLock::new();
static NEXT_STAGED_DOC_SEQ: AtomicU64 = AtomicU64::new(1);

fn staged_docs_lock() -> &'static Mutex<VecDeque<StagedInternalDocument>> {
    STAGED_INTERNAL_DOCS
        .get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_STAGED_INTERNAL_DOCS)))
}

fn strip_url_fragment(url: &str) -> &str {
    match url.split_once('#') {
        Some((before_hash, _frag)) => before_hash,
        None => url,
    }
}

fn generate_internal_doc_url(seq: u64, payload_len: usize) -> String {
    let seed_a = RandomState::new().hash_one((seq, payload_len, 0x9E37_79B9_7F4A_7C15u64));
    let seed_b =
        RandomState::new().hash_one((seed_a, seq.rotate_left(17), 0xBF58_476D_1CE4_E5B9u64));
    format!("{INTERNAL_DOC_URL_PREFIX}doc-{seq}-{seed_a:016x}{seed_b:016x}")
}

/// Stages raw UTF-8 HTML bytes in the bounded internal document ring and returns
/// its compact opaque `hros:doc-<seq>-<token>` URL (~46 bytes).
pub(crate) fn register_internal_html_document(html_bytes: Vec<u8>) -> String {
    let seq = NEXT_STAGED_DOC_SEQ.fetch_add(1, Ordering::Relaxed);
    let shared_bytes: Arc<[u8]> = Arc::from(html_bytes);
    let doc_url = generate_internal_doc_url(seq, shared_bytes.len());
    let mut guard = staged_docs_lock().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_STAGED_INTERNAL_DOCS {
        guard.pop_front();
    }
    guard.push_back(StagedInternalDocument {
        doc_url: doc_url.clone(),
        html_bytes: shared_bytes,
    });
    doc_url
}

/// Looks up staged HTML bytes by exact base `hros:` document URL (ignoring `#fragment`) in `O(1)`
/// memory via reference-counted `Arc<[u8]>` without cloning multi-megabyte HTML buffers under lock.
pub(crate) fn lookup_internal_html_document(url_str: &str) -> Option<Arc<[u8]>> {
    let base = strip_url_fragment(url_str.trim());
    let guard = staged_docs_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .rev()
        .find(|entry| entry.doc_url == base)
        .map(|entry| Arc::clone(&entry.html_bytes))
}

#[cfg(not(test))]
#[derive(Default)]
pub(crate) struct HrosInternalProtocolHandler;

#[cfg(not(test))]
impl ProtocolHandler for HrosInternalProtocolHandler {
    fn is_fetchable(&self) -> bool {
        false
    }

    fn is_secure(&self) -> bool {
        false
    }

    fn load(
        &self,
        request: &mut Request,
        _done_chan: &mut DoneChannel,
        _context: &FetchContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>> {
        let url = request.current_url();
        let is_nested = request
            .client
            .as_ref()
            .is_some_and(|client| client.is_nested_browsing_context);
        let response = if is_nested || !request.is_navigation_request() {
            Response::network_error(NetworkError::ResourceLoadError(
                "Blocked non-top-level access to internal HR-OS document".into(),
            ))
        } else if let Some(bytes) = lookup_internal_html_document(url.as_str()) {
            let mut resp = Response::new(url, ResourceFetchTiming::new(request.timing_type()));
            *resp.body.lock() = ResponseBody::Done(bytes.as_ref().to_vec());
            match "text/html; charset=utf-8".parse() {
                Ok(content_type) => {
                    resp.headers.insert("content-type", content_type);
                }
                Err(_hdr_err) => {
                    crate::html_loader::log_servo_diag(
                        b"[SERVO] Invalid static content-type header",
                    );
                }
            }
            resp.status = HttpStatus::default();
            resp
        } else {
            Response::network_error(NetworkError::ResourceLoadError(
                "Unknown internal HR-OS document".into(),
            ))
        };
        Box::pin(std::future::ready(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_doc_url_is_compact_unique_and_serves_exact_html() {
        let big_html = format!(
            "<!doctype html><html><body>{}</body></html>",
            "A".repeat(200_000)
        );
        let url_a = register_internal_html_document(big_html.as_bytes().to_vec());
        let url_b = register_internal_html_document(b"<h1>second</h1>".to_vec());

        assert!(url_a.starts_with("hros:doc-"));
        assert!(
            url_a.len() < 64,
            "URL must stay tiny, got {} bytes",
            url_a.len()
        );
        assert_ne!(url_a, url_b);
        assert_eq!(
            lookup_internal_html_document(&url_a).as_deref(),
            Some(big_html.as_bytes())
        );
        assert_eq!(
            lookup_internal_html_document(&format!("{url_a}#section")).as_deref(),
            Some(big_html.as_bytes())
        );
        assert_eq!(
            lookup_internal_html_document(&url_b).as_deref(),
            Some(b"<h1>second</h1>".as_slice())
        );
        assert_eq!(
            lookup_internal_html_document("hros:doc-0-00000000000000000000000000000000"),
            None
        );
    }

    #[test]
    fn internal_doc_ring_evicts_oldest_past_capacity() {
        let first = register_internal_html_document(b"first-evict-check".to_vec());
        for i in 0..MAX_STAGED_INTERNAL_DOCS {
            let next_url = register_internal_html_document(format!("doc-{i}").into_bytes());
            assert!(next_url.starts_with("hros:doc-"));
        }
        assert_eq!(lookup_internal_html_document(&first), None);
    }
}
