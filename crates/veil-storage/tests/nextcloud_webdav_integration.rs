//! End-to-end integration tests for [`NextcloudWebDavBackend`] against an in-process
//! mock Axum Nextcloud `WebDAV` server (Issue #125).
//!
//! Covers:
//! 1. Workspace mount/unmount (`MKCOL` multi-segment idempotency) and fail-closed unmounted
//!    isolation with zero HTTP requests.
//! 2. `PROPFIND Depth: 1` listing with namespace variants, multi-`<propstat>` (`200` + `404`),
//!    `&quot;` / weak `W/` `ETag` normalization, subpath + percent-encoded username,
//!    collection/stray-file filtering, and conflict copy detection (`list_conflicts`).
//! 3. XML security hardening: malformed XML, truncated XML, `<!DOCTYPE>` XXE, `<!ENTITY>`
//!    billion-laughs, unknown `&xxe;` entity, excessive nesting depth, and oversized `PROPFIND`
//!    body rejection.
//! 4. Streaming `get_blob` (`read_chunk_size`), simple `put_blob_atomic` (0-byte + multi-chunk),
//!    `404` mapping, `OC-ETag`, and `PROPFIND Depth: 0` fallback when `ETag` is omitted.
//! 5. Nextcloud Chunked Upload v2 (`MKCOL` -> zero-padded chunk `PUT`s -> atomic `MOVE /.file`
//!    with `Destination`/`OC-Total-Length`/`Overwrite`/`If-Match`/`If-None-Match`) plus verified
//!    `DELETE` staging cleanup on stream error, chunk failure, and `412` on `MOVE`.
//! 6. `412 Precondition Failed` optimistic concurrency conflicts on simple `PUT`, chunked `MOVE`,
//!    and `DELETE`, plus `SyncState::Conflict` event emission.
//! 7. Basic App Password and `OAuth` Bearer `TokenProvider` (including single-flight `401`
//!    refresh-and-retry under concurrency and persistent `401` fail-closed termination).
//! 8. `watch_sync_state` polling diffs (remote create, modify, delete, opaque & non-opaque
//!    conflict copies, transient `503` outage + recovery, and clean unmount cancellation).
//! 9. `429 Too Many Requests` (`Retry-After` delta-seconds + RFC 2822 clamped to `max_backoff`)
//!    and transient `503` exponential backoff retries.
//! 10. Security invariants: HTTPS-only default, loopback-only HTTP enforcement, embedded URL
//!     credential rejection, `302`/`307` redirect blocking with zero requests to target, CR/LF
//!     `ETag` injection rejection, and zero secret leakage in `Debug`/`Display`/`StorageError`.

#![forbid(unsafe_code)]

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED,
    LOCATION, RETRY_AFTER,
};
use axum::http::{HeaderValue, Request, Response, StatusCode};
use chrono::{Duration as ChronoDuration, Utc};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::timeout;
use veil_storage::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BearerToken, BearerTokenProvider, BlobAddress,
    BlobHydrationState, BlobId, BlobStream, BoxFuture, NextcloudWebDavAuth, NextcloudWebDavBackend,
    NextcloudWebDavConfig, StorageBackend, StorageError, SyncEvent, SyncEventStream, VersionToken,
    WorkspaceId, WriteCondition,
};

// ============================================================================
// Mock Axum Nextcloud WebDAV Server
// ============================================================================

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct StoredBlob {
    bytes: Vec<u8>,
    etag: String,
    last_modified: String,
}

#[derive(Debug, Clone)]
enum InjectedFault {
    Status {
        status: StatusCode,
        retry_after: Option<String>,
    },
    FailMethod {
        method: String,
        path_contains: Option<String>,
        status: StatusCode,
        retry_after: Option<String>,
    },
    Redirect {
        status: StatusCode,
        location: String,
    },
    FailChunkPut {
        chunk_name: String,
        status: StatusCode,
    },
    RawPropfindBody(Vec<u8>),
    StreamingChunkedPropfindBody(Vec<Vec<u8>>),
    Force412OnMove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PropfindStyle {
    StandardD,
    DefaultDavAndMultiPropstat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EtagMode {
    Standard,
    OmitOnPutAndGet,
    OcEtagOnMove,
}

struct RequestGate {
    method: String,
    path_suffix: String,
    arrived_tx: Option<oneshot::Sender<()>>,
    release_rx: oneshot::Receiver<()>,
    cancelled_flag: Option<Arc<AtomicBool>>,
    cancelled_notify: Option<Arc<Notify>>,
}

struct GateDropDetector {
    armed: bool,
    cancelled_flag: Option<Arc<AtomicBool>>,
    cancelled_notify: Option<Arc<Notify>>,
}

impl Drop for GateDropDetector {
    fn drop(&mut self) {
        if self.armed {
            if let Some(ref flag) = self.cancelled_flag {
                flag.store(true, Ordering::SeqCst);
            }
            if let Some(ref notify) = self.cancelled_notify {
                notify.notify_one();
            }
        }
    }
}

struct MockDavState {
    base_subpath: String,
    expected_auth: String,
    collections: BTreeSet<String>,
    blobs: BTreeMap<String, StoredBlob>,
    uploads: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    cleaned_upload_dirs: Vec<String>,
    recorded: Vec<RecordedRequest>,
    faults: VecDeque<InjectedFault>,
    etag_counter: u64,
    propfind_style: PropfindStyle,
    etag_mode: EtagMode,
    bad_etag_on_get: Option<String>,
    force_outage_503: bool,
    gate: Option<RequestGate>,
}

impl MockDavState {
    fn new(base_subpath: &str, expected_auth: &str) -> Self {
        let trimmed = base_subpath.trim_end_matches('/').to_owned();
        let mut collections = BTreeSet::new();
        collections.insert(format!("{trimmed}/remote.php/dav/files"));
        Self {
            base_subpath: trimmed,
            expected_auth: expected_auth.to_owned(),
            collections,
            blobs: BTreeMap::new(),
            uploads: BTreeMap::new(),
            cleaned_upload_dirs: Vec::new(),
            recorded: Vec::new(),
            faults: VecDeque::new(),
            etag_counter: 0,
            propfind_style: PropfindStyle::StandardD,
            etag_mode: EtagMode::Standard,
            bad_etag_on_get: None,
            force_outage_503: false,
            gate: None,
        }
    }

    fn next_etag(&mut self) -> String {
        self.etag_counter += 1;
        format!("nc-etag-{}", self.etag_counter)
    }

    fn files_root(&self, encoded_user: &str) -> String {
        format!("{}/remote.php/dav/files/{encoded_user}", self.base_subpath)
    }
}

struct MockDavServer {
    base_url: String,
    state: Arc<Mutex<MockDavState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockDavServer {
    async fn start(
        base_subpath: &str,
        encoded_user: &str,
        expected_auth: &str,
    ) -> io::Result<Self> {
        let mut state = MockDavState::new(base_subpath, expected_auth);
        let user_root = state.files_root(encoded_user);
        state.collections.insert(user_root);
        let shared = Arc::new(Mutex::new(state));

        let app = Router::new()
            .fallback(handle_webdav_request)
            .with_state(Arc::clone(&shared));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let subpath = base_subpath.trim_end_matches('/');
        let base_url = format!("http://{addr}{subpath}");
        Ok(Self {
            base_url,
            state: shared,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockDavState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for MockDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn header_str(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    headers.get(&name.to_ascii_lowercase()).cloned()
}

fn strip_etag_quotes(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    without_weak
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(without_weak)
        .to_owned()
}

fn extract_destination_path(dest: &str) -> String {
    if let Some((_, after_scheme)) = dest.split_once("://")
        && let Some((_, path_part)) = after_scheme.split_once('/')
    {
        return format!("/{path_part}");
    }
    dest.to_owned()
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn build_response(
    status: StatusCode,
    headers: Vec<(&str, String)>,
    body: Vec<u8>,
) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[allow(clippy::too_many_lines)]
async fn handle_webdav_request(
    State(state): State<Arc<Mutex<MockDavState>>>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().trim_end_matches('/').to_owned();
    let mut headers = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    let body = to_bytes(req.into_body(), 32 * 1024 * 1024)
        .await
        .map_or_else(|_| Vec::new(), |b| b.to_vec());

    let matched_gate = {
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recorded.push(RecordedRequest {
            method: method.clone(),
            path: path.clone(),
            headers: headers.clone(),
        });

        // Enforce authentication first (except when testing redirects or outages if fault is queued).
        let auth = header_str(&headers, AUTHORIZATION.as_str()).unwrap_or_default();
        if auth != guard.expected_auth {
            return build_response(StatusCode::UNAUTHORIZED, vec![], Vec::new());
        }

        let should_gate = guard
            .gate
            .as_ref()
            .is_some_and(|g| g.method == method && path.ends_with(&g.path_suffix));
        if should_gate { guard.gate.take() } else { None }
    };

    if let Some(mut gate) = matched_gate {
        let mut detector = GateDropDetector {
            armed: true,
            cancelled_flag: gate.cancelled_flag.take(),
            cancelled_notify: gate.cancelled_notify.take(),
        };
        if let Some(tx) = gate.arrived_tx.take() {
            let _ = tx.send(());
        }
        let _ = gate.release_rx.await;
        detector.armed = false;
    }

    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);

    if guard.force_outage_503 {
        return build_response(StatusCode::SERVICE_UNAVAILABLE, vec![], Vec::new());
    }

    // Check targeted or general injected faults.
    if let Some(front) = guard.faults.front().cloned() {
        match front {
            InjectedFault::Status {
                status,
                retry_after,
            } => {
                guard.faults.pop_front();
                let mut hdrs = Vec::new();
                if let Some(ra) = retry_after {
                    hdrs.push((RETRY_AFTER.as_str(), ra));
                }
                return build_response(status, hdrs, Vec::new());
            }
            InjectedFault::FailMethod {
                method: ref target_method,
                path_contains: ref target_sub,
                status,
                retry_after,
            } if method == *target_method
                && target_sub.as_deref().is_none_or(|sub| path.contains(sub)) =>
            {
                guard.faults.pop_front();
                let mut hdrs = Vec::new();
                if let Some(ra) = retry_after {
                    hdrs.push((RETRY_AFTER.as_str(), ra));
                }
                return build_response(status, hdrs, Vec::new());
            }
            InjectedFault::Redirect { status, location } => {
                guard.faults.pop_front();
                return build_response(status, vec![(LOCATION.as_str(), location)], Vec::new());
            }
            InjectedFault::FailChunkPut { chunk_name, status }
                if method == "PUT" && path.ends_with(&format!("/{chunk_name}")) =>
            {
                guard.faults.pop_front();
                return build_response(status, vec![], Vec::new());
            }
            InjectedFault::RawPropfindBody(raw) if method == "PROPFIND" => {
                guard.faults.pop_front();
                return build_response(
                    StatusCode::MULTI_STATUS,
                    vec![(
                        CONTENT_TYPE.as_str(),
                        "application/xml; charset=utf-8".to_owned(),
                    )],
                    raw,
                );
            }
            InjectedFault::StreamingChunkedPropfindBody(chunks) if method == "PROPFIND" => {
                guard.faults.pop_front();
                let stream =
                    futures_util::stream::iter(chunks.into_iter().map(Ok::<Vec<u8>, io::Error>));
                let mut resp = Response::new(Body::from_stream(stream));
                *resp.status_mut() = StatusCode::MULTI_STATUS;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/xml; charset=utf-8"),
                );
                return resp;
            }
            InjectedFault::Force412OnMove if method == "MOVE" => {
                guard.faults.pop_front();
                return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
            }
            _ => {}
        }
    }

    let is_upload_path = path.contains("/remote.php/dav/uploads/");

    match method.as_str() {
        "MKCOL" => {
            if is_upload_path {
                guard.uploads.entry(path).or_default();
                return build_response(StatusCode::CREATED, vec![], Vec::new());
            }
            if guard.collections.contains(&path) || guard.blobs.contains_key(&path) {
                return build_response(StatusCode::METHOD_NOT_ALLOWED, vec![], Vec::new());
            }
            let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
            if !guard.collections.contains(parent) {
                return build_response(StatusCode::CONFLICT, vec![], Vec::new());
            }
            guard.collections.insert(path);
            build_response(StatusCode::CREATED, vec![], Vec::new())
        }
        "PUT" => {
            if is_upload_path {
                let Some((dir, chunk_name)) = path.rsplit_once('/') else {
                    return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
                };
                let Some(staging) = guard.uploads.get_mut(dir) else {
                    return build_response(StatusCode::CONFLICT, vec![], Vec::new());
                };
                staging.insert(chunk_name.to_owned(), body);
                return build_response(StatusCode::CREATED, vec![], Vec::new());
            }

            let existing = guard.blobs.get(&path).cloned();
            if header_str(&headers, IF_NONE_MATCH.as_str()).as_deref() == Some("*")
                && existing.is_some()
            {
                return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
            }
            if let Some(if_match) = header_str(&headers, IF_MATCH.as_str()) {
                let want = strip_etag_quotes(&if_match);
                let matches = existing.as_ref().is_some_and(|b| b.etag == want);
                if !matches {
                    return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
                }
            }

            let etag = guard.next_etag();
            let created = existing.is_none();
            guard.blobs.insert(
                path,
                StoredBlob {
                    bytes: body,
                    etag: etag.clone(),
                    last_modified: "Mon, 08 Dec 2026 12:00:00 GMT".to_owned(),
                },
            );

            let mut resp_hdrs = Vec::new();
            if guard.etag_mode != EtagMode::OmitOnPutAndGet {
                resp_hdrs.push((ETAG.as_str(), format!("\"{etag}\"")));
            }
            let status = if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            };
            build_response(status, resp_hdrs, Vec::new())
        }
        "MOVE" => {
            let Some(upload_dir) = path.strip_suffix("/.file") else {
                return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
            };
            let Some(dest_raw) = header_str(&headers, "destination") else {
                return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
            };
            // RFC 4918 §9.9 & §10.4: `If-Match` / `If-None-Match` on `MOVE /.file` apply to the
            // staging Request-URI (`/.file`), NOT `Destination`. Reject them strictly like SabreDAV.
            if header_str(&headers, IF_MATCH.as_str()).is_some()
                || header_str(&headers, IF_NONE_MATCH.as_str()).is_some()
            {
                return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
            }
            let dest_path = extract_destination_path(&dest_raw)
                .trim_end_matches('/')
                .to_owned();

            let existing = guard.blobs.get(&dest_path).cloned();
            let overwrite_f = header_str(&headers, "overwrite").as_deref() == Some("F");
            if overwrite_f && existing.is_some() {
                return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
            }
            if let Some(if_hdr) = header_str(&headers, "if") {
                let Some((tagged_url, want_etag)) = parse_rfc4918_destination_if_header(&if_hdr)
                else {
                    return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
                };
                let tagged_path = extract_destination_path(tagged_url)
                    .trim_end_matches('/')
                    .to_owned();
                if tagged_path != dest_path || existing.as_ref().is_none_or(|b| b.etag != want_etag)
                {
                    return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
                }
            }

            let Some(chunks) = guard.uploads.remove(upload_dir) else {
                return build_response(StatusCode::NOT_FOUND, vec![], Vec::new());
            };
            let mut assembled = Vec::new();
            for chunk_data in chunks.values() {
                assembled.extend_from_slice(chunk_data);
            }
            if let Some(total_str) = header_str(&headers, "oc-total-length")
                && total_str.parse::<usize>().ok() != Some(assembled.len())
            {
                return build_response(StatusCode::BAD_REQUEST, vec![], Vec::new());
            }

            let etag = guard.next_etag();
            let created = existing.is_none();
            guard.blobs.insert(
                dest_path,
                StoredBlob {
                    bytes: assembled,
                    etag: etag.clone(),
                    last_modified: "Mon, 08 Dec 2026 12:00:00 GMT".to_owned(),
                },
            );
            let mut resp_hdrs = Vec::new();
            match guard.etag_mode {
                EtagMode::OcEtagOnMove => resp_hdrs.push(("oc-etag", format!("\"{etag}\""))),
                EtagMode::Standard => resp_hdrs.push((ETAG.as_str(), format!("\"{etag}\""))),
                EtagMode::OmitOnPutAndGet => {}
            }
            let status = if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            };
            build_response(status, resp_hdrs, Vec::new())
        }
        "GET" => {
            let Some(blob) = guard.blobs.get(&path).cloned() else {
                return build_response(StatusCode::NOT_FOUND, vec![], Vec::new());
            };
            let mut resp_hdrs = vec![
                (CONTENT_TYPE.as_str(), BLOB_CONTENT_TYPE.to_owned()),
                (CONTENT_LENGTH.as_str(), blob.bytes.len().to_string()),
                (LAST_MODIFIED.as_str(), blob.last_modified),
            ];
            if let Some(ref bad) = guard.bad_etag_on_get {
                let mut builder = Response::builder().status(StatusCode::OK);
                for (k, v) in resp_hdrs {
                    builder = builder.header(k, v);
                }
                if let Ok(hv) = HeaderValue::from_bytes(bad.as_bytes()) {
                    builder = builder.header(ETAG, hv);
                }
                return builder
                    .body(Body::from(blob.bytes))
                    .unwrap_or_else(|_| Response::new(Body::empty()));
            }
            if guard.etag_mode != EtagMode::OmitOnPutAndGet {
                resp_hdrs.push((ETAG.as_str(), format!("\"{}\"", blob.etag)));
            }
            build_response(StatusCode::OK, resp_hdrs, blob.bytes)
        }
        "DELETE" => {
            if is_upload_path {
                guard.uploads.remove(&path);
                guard.cleaned_upload_dirs.push(path);
                return build_response(StatusCode::NO_CONTENT, vec![], Vec::new());
            }
            let Some(existing) = guard.blobs.get(&path).cloned() else {
                return build_response(StatusCode::NOT_FOUND, vec![], Vec::new());
            };
            if let Some(if_match) = header_str(&headers, IF_MATCH.as_str()) {
                let want = strip_etag_quotes(&if_match);
                if existing.etag != want {
                    return build_response(StatusCode::PRECONDITION_FAILED, vec![], Vec::new());
                }
            }
            guard.blobs.remove(&path);
            build_response(StatusCode::NO_CONTENT, vec![], Vec::new())
        }
        "PROPFIND" => {
            let depth = header_str(&headers, "depth").unwrap_or_else(|| "1".to_owned());
            if depth == "0" {
                if let Some(blob) = guard.blobs.get(&path) {
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>&quot;{}&quot;</d:getetag><d:getcontentlength>{}</d:getcontentlength><d:getlastmodified>{}</d:getlastmodified><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                        xml_escape(&path),
                        xml_escape(&blob.etag),
                        blob.bytes.len(),
                        xml_escape(&blob.last_modified),
                    );
                    return build_response(
                        StatusCode::MULTI_STATUS,
                        vec![(
                            CONTENT_TYPE.as_str(),
                            "application/xml; charset=utf-8".to_owned(),
                        )],
                        xml.into_bytes(),
                    );
                }
                if guard.collections.contains(&path) {
                    let xml = format!(
                        r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>{}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                        xml_escape(&path)
                    );
                    return build_response(
                        StatusCode::MULTI_STATUS,
                        vec![(
                            CONTENT_TYPE.as_str(),
                            "application/xml; charset=utf-8".to_owned(),
                        )],
                        xml.into_bytes(),
                    );
                }
                return build_response(StatusCode::NOT_FOUND, vec![], Vec::new());
            }

            if let Some(blob) = guard.blobs.get(&path) {
                let xml = format!(
                    r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>&quot;{}&quot;</d:getetag><d:getcontentlength>{}</d:getcontentlength><d:getlastmodified>{}</d:getlastmodified><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                    xml_escape(&path),
                    xml_escape(&blob.etag),
                    blob.bytes.len(),
                    xml_escape(&blob.last_modified),
                );
                return build_response(
                    StatusCode::MULTI_STATUS,
                    vec![(
                        CONTENT_TYPE.as_str(),
                        "application/xml; charset=utf-8".to_owned(),
                    )],
                    xml.into_bytes(),
                );
            }

            if !guard.collections.contains(&path) {
                return build_response(StatusCode::NOT_FOUND, vec![], Vec::new());
            }

            let xml = render_propfind_depth_1(&guard, &path);
            build_response(
                StatusCode::MULTI_STATUS,
                vec![(
                    CONTENT_TYPE.as_str(),
                    "application/xml; charset=utf-8".to_owned(),
                )],
                xml.into_bytes(),
            )
        }
        _ => build_response(StatusCode::METHOD_NOT_ALLOWED, vec![], Vec::new()),
    }
}

fn parse_rfc4918_destination_if_header(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix('<')?;
    let (url, after_url) = rest.split_once('>')?;
    let cond = after_url.trim().strip_prefix("([")?.strip_suffix("])")?;
    let etag = cond.strip_prefix('"')?.strip_suffix('"')?;
    if url.is_empty() || etag.is_empty() {
        return None;
    }
    Some((url, etag))
}

fn render_propfind_depth_1(state: &MockDavState, collection_path: &str) -> String {
    let prefix = format!("{collection_path}/");
    let mut xml = String::new();
    match state.propfind_style {
        PropfindStyle::StandardD => {
            xml.push_str(r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">"#);
            let _ = write!(
                xml,
                r"<d:response><d:href>{}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>&quot;dir-etag&quot;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                xml_escape(collection_path)
            );
            for col in &state.collections {
                if let Some(rest) = col.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    let _ = write!(
                        xml,
                        r"<d:response><d:href>{}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        xml_escape(col)
                    );
                }
            }
            for (blob_path, blob) in &state.blobs {
                if let Some(rest) = blob_path.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    let _ = write!(
                        xml,
                        r"<d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>&quot;{}&quot;</d:getetag><d:getcontentlength>{}</d:getcontentlength><d:getlastmodified>{}</d:getlastmodified><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        xml_escape(blob_path),
                        xml_escape(&blob.etag),
                        blob.bytes.len(),
                        xml_escape(&blob.last_modified),
                    );
                }
            }
            xml.push_str("</d:multistatus>");
        }
        PropfindStyle::DefaultDavAndMultiPropstat => {
            xml.push_str(r#"<?xml version="1.0" encoding="utf-8"?><multistatus xmlns="DAV:">"#);
            let _ = write!(
                xml,
                r"<response><href>{}/</href><propstat><prop><resourcetype><collection/></resourcetype></prop><status>HTTP/1.1 200 OK</status></propstat></response>",
                xml_escape(collection_path)
            );
            // Out-of-workspace entry that must be ignored
            xml.push_str(
                r#"<response><href>/other/workspace/blob_escape</href><propstat><prop><getetag>"escape"</getetag><getcontentlength>99</getcontentlength><resourcetype/></prop><status>HTTP/1.1 200 OK</status></propstat></response>"#,
            );
            for (idx, (blob_path, blob)) in state.blobs.iter().enumerate() {
                if let Some(rest) = blob_path.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    let etag_rendered = if idx % 2 == 0 {
                        format!("W/&quot;{}&quot;", xml_escape(&blob.etag))
                    } else {
                        format!("&quot;{}&quot;", xml_escape(&blob.etag))
                    };
                    let _ = write!(
                        xml,
                        r"<response><href>{}</href><propstat><prop><getetag>{}</getetag><getcontentlength>{}</getcontentlength><getlastmodified>{}</getlastmodified><resourcetype/></prop><status>HTTP/1.1 200 OK</status></propstat><propstat><prop><getetag>&quot;wrong-404-etag&quot;</getetag></prop><status>HTTP/1.1 404 Not Found</status></propstat></response>",
                        xml_escape(blob_path),
                        etag_rendered,
                        blob.bytes.len(),
                        xml_escape(&blob.last_modified),
                    );
                }
            }
            xml.push_str("</multistatus>");
        }
    }
    xml
}

fn basic_auth_value(user: &str, pass: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = format!("{user}:{pass}");
    let bytes = input.as_bytes();
    let mut out = String::from("Basic ");
    let mut chunks = bytes.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(TABLE[(n & 0x3F) as usize]));
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

async fn recv_matching_event(
    stream: &mut SyncEventStream,
    predicate: impl Fn(&SyncEvent) -> bool,
) -> Result<SyncEvent, String> {
    timeout(Duration::from_secs(4), async {
        loop {
            match stream.next_event().await {
                Some(Ok(evt)) if predicate(&evt) => return Ok(evt),
                Some(Ok(_) | Err(StorageError::WatchLagged { .. })) => {}
                Some(Err(err)) => return Err(format!("unexpected watch error: {err}")),
                None => return Err("watch stream closed before expected event".to_owned()),
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for expected sync event".to_owned())?
}

// ============================================================================
// Scenario 1: Workspace Mount/Unmount & Fail-Closed Isolation
// ============================================================================

#[tokio::test]
async fn mount_unmount_multi_segment_mkcol_and_unmounted_zero_http_isolation() {
    let auth = basic_auth_value("alice", "app-pass-01");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "app-pass-01")
        .with_allow_insecure_http(true)
        .with_root_path("Org/Team Veil")
        .with_watch_interval(Duration::from_millis(25));
    let backend = NextcloudWebDavBackend::new(cfg.clone()).unwrap();

    let ws_mounted = WorkspaceId::new("ws_mounted_01").unwrap();
    let ws_unmounted = WorkspaceId::new("ws_unmounted_02").unwrap();
    let addr_unmounted = BlobAddress::new(ws_unmounted.clone(), BlobId::new("blob_01").unwrap());

    // All operations on an unmounted workspace MUST fail closed with ZERO HTTP traffic.
    assert!(matches!(
        backend.list_blobs(&ws_unmounted).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.get_blob(&addr_unmounted).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend
            .put_blob_atomic(
                &addr_unmounted,
                BlobStream::from_bytes(b"cipher".to_vec()),
                WriteCondition::Any
            )
            .await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.delete_blob(&addr_unmounted, None).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.watch_sync_state(&ws_unmounted).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.head_blob(&addr_unmounted).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert!(matches!(
        backend.list_conflicts(&ws_unmounted).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ));
    assert_eq!(server.lock().recorded.len(), 0);

    // Mount creates multi-segment root + workspace via sequential MKCOL.
    backend.mount_workspace(&ws_mounted).await.unwrap();
    assert!(backend.is_workspace_mounted(&ws_mounted).await.unwrap());
    assert_eq!(
        backend.mounted_workspaces().await.unwrap(),
        vec![ws_mounted.clone()]
    );

    let mkcol_paths: Vec<String> = server
        .lock()
        .recorded
        .iter()
        .filter(|r| r.method == "MKCOL")
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(
        mkcol_paths,
        vec![
            "/remote.php/dav/files/alice/Org",
            "/remote.php/dav/files/alice/Org/Team%20Veil",
            "/remote.php/dav/files/alice/Org/Team%20Veil/ws_mounted_01",
        ]
    );

    // Second backend mounting the same workspace handles 405 Method Not Allowed idempotently.
    let backend2 = NextcloudWebDavBackend::new(cfg).unwrap();
    backend2.mount_workspace(&ws_mounted).await.unwrap();

    // Put a blob, start a watcher, then unmount -> stream closes cleanly, remote blob stays intact.
    let addr = BlobAddress::new(ws_mounted.clone(), BlobId::new("blob_keep").unwrap());
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"encrypted-payload".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    let mut watch = backend.watch_sync_state(&ws_mounted).await.unwrap();
    backend.unmount_workspace(&ws_mounted).await.unwrap();
    assert!(!backend.is_workspace_mounted(&ws_mounted).await.unwrap());
    assert!(
        timeout(Duration::from_secs(2), watch.next_event())
            .await
            .unwrap()
            .is_none()
    );

    // Remote blob was NOT deleted by unmount; second backend still reads it.
    let obj = backend2.get_blob(&addr).await.unwrap();
    assert_eq!(
        obj.stream.collect_all().await.unwrap(),
        b"encrypted-payload"
    );
}

// ============================================================================
// Scenario 2: PROPFIND Listing, Namespace Variants, Subpath, Conflicts
// ============================================================================

#[tokio::test]
async fn propfind_listing_handles_subpath_percent_user_namespaces_multi_propstat_and_conflicts() {
    let user = "alice@example.com";
    let encoded_user = "alice%40example.com";
    let auth = basic_auth_value(user, "pw-subpath");
    let server = MockDavServer::start("/nextcloud", encoded_user, &auth)
        .await
        .unwrap();
    server.lock().propfind_style = PropfindStyle::DefaultDavAndMultiPropstat;

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, user, "pw-subpath")
        .with_allow_insecure_http(true)
        .with_root_path("Veil");
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_list_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Seed remote workspace with blobs (unsorted), a subdirectory, stray non-opaque files,
    // and an opaque Nextcloud conflict copy.
    {
        let mut s = server.lock();
        let ws_path = format!("{}/Veil/{}", s.files_root(encoded_user), ws.as_str());
        s.collections.insert(format!("{ws_path}/subdir_ignored"));
        for (name, data, etag) in [
            ("blob_z", b"zzz".as_slice(), "etag-z"),
            ("blob_a", b"aaa".as_slice(), "etag-a"),
            (
                "blob_a_conflict-20261208-120000",
                b"conflict-data".as_slice(),
                "etag-conflict",
            ),
            (".DS_Store", b"mac".as_slice(), "etag-ds"),
            ("report.docx", b"stray".as_slice(), "etag-docx"),
        ] {
            s.blobs.insert(
                format!("{ws_path}/{name}"),
                StoredBlob {
                    bytes: data.to_vec(),
                    etag: etag.to_owned(),
                    last_modified: "Mon, 08 Dec 2026 12:00:00 GMT".to_owned(),
                },
            );
        }
    }

    let listed = backend.list_blobs(&ws).await.unwrap();
    let ids: Vec<&str> = listed.iter().map(|m| m.id.as_str()).collect();
    // Deterministic ascending BlobId order; stray non-opaque files, subdirs, and out-of-workspace
    // hrefs are excluded; 404 propstat ETags are ignored; W/ and &quot; ETags normalized.
    assert_eq!(
        ids,
        vec!["blob_a", "blob_a_conflict-20261208-120000", "blob_z"]
    );
    assert_eq!(listed[0].version.as_str(), "etag-a");
    assert_eq!(listed[1].version.as_str(), "etag-conflict");
    assert_eq!(listed[2].version.as_str(), "etag-z");

    let conflicts = backend.list_conflicts(&ws).await.unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].0.as_str(), "blob_a");
    assert_eq!(
        conflicts[0].1.id.as_str(),
        "blob_a_conflict-20261208-120000"
    );
}

// ============================================================================
// Scenario 3: XML Security Hardening (XXE, Malformed, Depth, Oversized)
// ============================================================================

#[tokio::test]
async fn propfind_rejects_malformed_truncated_xxe_unknown_entity_deep_and_oversized_xml() {
    let auth = basic_auth_value("alice", "pw-xml");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-xml")
        .with_allow_insecure_http(true)
        .with_max_propfind_response_bytes(1024);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_xml_sec").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let mut deeply_nested = String::from(r#"<d:multistatus xmlns:d="DAV:">"#);
    for _ in 0..70 {
        deeply_nested.push_str("<d:x>");
    }
    for _ in 0..70 {
        deeply_nested.push_str("</d:x>");
    }
    deeply_nested.push_str("</d:multistatus>");

    let oversized = format!(
        r#"<d:multistatus xmlns:d="DAV:"><!-- {} --></d:multistatus>"#,
        "A".repeat(2048)
    );

    let payloads: Vec<(&str, Vec<u8>)> = vec![
        (
            "malformed",
            b"<d:multistatus xmlns:d=\"DAV:\"><d:response></d:wrong></d:multistatus>".to_vec(),
        ),
        (
            "truncated",
            b"<d:multistatus xmlns:d=\"DAV:\"><d:response>".to_vec(),
        ),
        (
            "doctype_xxe",
            br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><d:multistatus xmlns:d="DAV:"></d:multistatus>"#.to_vec(),
        ),
        (
            "entity_bomb",
            br#"<?xml version="1.0"?><!ENTITY lol "lol"><d:multistatus xmlns:d="DAV:"></d:multistatus>"#.to_vec(),
        ),
        (
            "unknown_custom_entity",
            b"<d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>&xxe;</d:href></d:response></d:multistatus>".to_vec(),
        ),
        ("excessive_depth", deeply_nested.into_bytes()),
        ("oversized", oversized.into_bytes()),
    ];

    for (label, body) in payloads {
        server
            .lock()
            .faults
            .push_back(InjectedFault::RawPropfindBody(body));
        let res = backend.list_blobs(&ws).await;
        assert!(
            matches!(res, Err(StorageError::BackendUnavailable(_))),
            "expected BackendUnavailable for XML case `{label}`, got {res:?}"
        );
    }
}

// ============================================================================
// Scenario 4: Streaming get_blob, Simple put_blob_atomic, 404 & ETag Fallbacks
// ============================================================================

#[tokio::test]
async fn streaming_get_simple_put_empty_blob_404_and_missing_etag_propfind_fallback() {
    let auth = basic_auth_value("alice", "pw-rw");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-rw")
        .with_allow_insecure_http(true)
        .with_read_chunk_size(7);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_rw_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // 404 on missing blob
    let missing = BlobAddress::new(ws.clone(), BlobId::new("blob_absent").unwrap());
    assert!(matches!(
        backend.get_blob(&missing).await,
        Err(StorageError::NotFound { .. })
    ));

    // 0-byte blob round-trip
    let empty_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_empty").unwrap());
    let empty_meta = backend
        .put_blob_atomic(
            &empty_addr,
            BlobStream::empty(),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(empty_meta.size_bytes, 0);
    assert_eq!(empty_meta.hydration, BlobHydrationState::Hydrated);
    let empty_obj = backend.get_blob(&empty_addr).await.unwrap();
    assert_eq!(
        empty_obj.stream.collect_all().await.unwrap(),
        Vec::<u8>::new()
    );

    // Multi-chunk streaming get_blob respecting read_chunk_size=7
    let payload: Vec<u8> = (0_u8..50).collect();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_streamed").unwrap());
    let put_meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(payload.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(put_meta.size_bytes, 50);

    // Verify Content-Type: application/octet-stream on PUT
    let put_req = server
        .lock()
        .recorded
        .iter()
        .rfind(|r| r.method == "PUT")
        .cloned()
        .unwrap();
    assert_eq!(
        header_str(&put_req.headers, CONTENT_TYPE.as_str()).as_deref(),
        Some(BLOB_CONTENT_TYPE)
    );

    let mut obj = backend.get_blob(&addr).await.unwrap();
    assert_eq!(obj.metadata.version, put_meta.version);
    assert_eq!(obj.metadata.hydration, BlobHydrationState::Hydrated);
    let mut chunks = Vec::new();
    let mut collected = Vec::new();
    while let Some(chunk) = obj.stream.next_chunk().await {
        let c = chunk.unwrap();
        assert!(c.len() <= 7);
        chunks.push(c.len());
        collected.extend_from_slice(&c);
    }
    assert!(chunks.len() >= 8);
    assert_eq!(collected, payload);

    // head_blob returns metadata without downloading body, and 404 -> NotFound
    let head = backend.head_blob(&addr).await.unwrap();
    assert_eq!(head.version, put_meta.version);
    assert_eq!(head.size_bytes, 50);
    assert!(matches!(
        backend.head_blob(&missing).await,
        Err(StorageError::NotFound { .. })
    ));

    // Server omits ETag on PUT & GET -> backend falls back to PROPFIND Depth: 0 cleanly
    server.lock().etag_mode = EtagMode::OmitOnPutAndGet;
    let fallback_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_no_etag_hdr").unwrap());
    let meta = backend
        .put_blob_atomic(
            &fallback_addr,
            BlobStream::from_bytes(b"fallback-etag-body".to_vec()),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    assert_ne!(meta.version.as_str(), "");
    let fetched = backend.get_blob(&fallback_addr).await.unwrap();
    assert_eq!(fetched.metadata.version, meta.version);
    assert_eq!(
        fetched.stream.collect_all().await.unwrap(),
        b"fallback-etag-body"
    );
}

// ============================================================================
// Scenario 5: Chunked Upload v2 + Verified Staging DELETE Cleanup on Failures
// ============================================================================

fn assert_chunked_upload_v2_requests(server: &MockDavServer) {
    let s = server.lock();
    assert_eq!(
        s.uploads.len(),
        0,
        "staging uploads dir must be empty after commit"
    );
    let upload_reqs: Vec<&RecordedRequest> = s
        .recorded
        .iter()
        .filter(|r| r.path.contains("/remote.php/dav/uploads/alice/"))
        .collect();
    assert_eq!(upload_reqs.len(), 6);
    assert_eq!(upload_reqs[0].method, "MKCOL");
    assert!(header_str(&upload_reqs[0].headers, "destination").is_some());
    for (offset, req) in upload_reqs[1..=4].iter().enumerate() {
        let chunk_idx = offset + 1;
        assert_eq!(req.method, "PUT");
        assert!(req.path.ends_with(&format!("/{chunk_idx:05}")));
        assert_eq!(
            header_str(&req.headers, CONTENT_TYPE.as_str()).as_deref(),
            Some(BLOB_CONTENT_TYPE)
        );
        assert!(header_str(&req.headers, "destination").is_some());
    }
    assert_eq!(upload_reqs[5].method, "MOVE");
    assert!(upload_reqs[5].path.ends_with("/.file"));
    assert_eq!(
        header_str(&upload_reqs[5].headers, "oc-total-length").as_deref(),
        Some("35")
    );
    assert_eq!(
        header_str(&upload_reqs[5].headers, "overwrite").as_deref(),
        Some("F")
    );
    assert!(
        header_str(&upload_reqs[5].headers, IF_NONE_MATCH.as_str()).is_none(),
        "RFC 4918: MOVE /.file must NOT send If-None-Match"
    );
    assert!(
        header_str(&upload_reqs[5].headers, IF_MATCH.as_str()).is_none(),
        "RFC 4918: MOVE /.file must NOT send If-Match"
    );
}

#[tokio::test]
async fn chunked_upload_v2_assembles_atomically_and_cleans_up_staging_on_all_errors() {
    let auth = basic_auth_value("alice", "pw-chunk");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();
    server.lock().etag_mode = EtagMode::OcEtagOnMove;

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-chunk")
        .with_allow_insecure_http(true)
        .with_chunk_threshold_bytes(16)
        .with_chunk_size_bytes(10)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_chunk_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Happy path: 35-byte blob (> threshold 16) -> MKCOL + 4 chunks (00001..00004) + MOVE /.file
    let payload: Vec<u8> = (0_u8..35).collect();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_large").unwrap());
    let meta_v1 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes_chunked(&payload, 6),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta_v1.size_bytes, 35);
    assert_chunked_upload_v2_requests(&server);

    let roundtrip = backend.get_blob(&addr).await.unwrap();
    assert_eq!(roundtrip.stream.collect_all().await.unwrap(), payload);

    // (a) Mid-stream BlobStream error after crossing threshold triggers DELETE cleanup
    let failing_stream = BlobStream::from_fallible_chunks([
        Ok(vec![1_u8; 20]),
        Err(StorageError::StreamError("simulated read drop".to_owned())),
    ]);
    let err = backend
        .put_blob_atomic(
            &addr,
            failing_stream,
            WriteCondition::IfMatch(meta_v1.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::StreamError(_)));
    assert_eq!(server.lock().cleaned_upload_dirs.len(), 1);
    assert_eq!(server.lock().uploads.len(), 0);

    // (b) Server 500 on chunk 00002 triggers DELETE cleanup
    server.lock().faults.push_back(InjectedFault::FailChunkPut {
        chunk_name: "00002".to_owned(),
        status: StatusCode::INTERNAL_SERVER_ERROR,
    });
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![2_u8; 25]),
            WriteCondition::IfMatch(meta_v1.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(server.lock().cleaned_upload_dirs.len(), 2);
    assert_eq!(server.lock().uploads.len(), 0);

    // (c1) Stale ETag fails fast at preflight BEFORE creating staging dirs or uploading chunks
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![3_u8; 25]),
            WriteCondition::IfMatch(VersionToken::new("stale-etag").unwrap()),
        )
        .await
        .unwrap_err();
    assert!(err.is_conflict());
    assert_eq!(
        server.lock().cleaned_upload_dirs.len(),
        2,
        "fail-fast preflight conflict must not allocate or leak a staging directory"
    );
    assert_eq!(server.lock().uploads.len(), 0);

    // (c2) 412 Precondition Failed on final MOVE (Overwrite: F against existing blob) triggers DELETE cleanup
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![4_u8; 25]),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(err.is_conflict());
    assert_eq!(server.lock().cleaned_upload_dirs.len(), 3);
    assert_eq!(server.lock().uploads.len(), 0);

    // Verify original v1 blob remained completely untouched on all failures
    let still_v1 = backend.get_blob(&addr).await.unwrap();
    assert_eq!(still_v1.metadata.version, meta_v1.version);
    assert_eq!(still_v1.stream.collect_all().await.unwrap(), payload);
}

// ============================================================================
// Scenario 6: 412 Optimistic Concurrency Conflicts & Conflict Events
// ============================================================================

#[tokio::test]
async fn optimistic_concurrency_412_conflicts_on_put_move_and_delete_emit_conflict_events() {
    let auth = basic_auth_value("alice", "pw-occ");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-occ")
        .with_allow_insecure_http(true)
        .with_chunk_threshold_bytes(16)
        .with_chunk_size_bytes(10)
        .with_watch_interval(Duration::from_secs(30));
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_occ_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let mut watch = backend.watch_sync_state(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_doc").unwrap());

    let v1 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1-data".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    // Simple PUT IfNotExists on existing blob -> Conflict + SyncState::Conflict event
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-dup".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StorageError::Conflict {
            expected: None,
            actual: Some(ref actual),
            ..
        } if actual == v1.version.as_str()
    ));
    let evt = recv_matching_event(&mut watch, |e| e.state.is_conflict())
        .await
        .unwrap();
    assert_eq!(evt.blob_id, Some(addr.blob_id.clone()));

    // Simple PUT IfMatch(stale) -> Conflict
    let stale = VersionToken::new("stale-token").unwrap();
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-stale".to_vec()),
            WriteCondition::IfMatch(stale.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StorageError::Conflict {
            expected: Some(ref exp),
            actual: Some(ref act),
            ..
        } if exp == "stale-token" && act == v1.version.as_str()
    ));
    let _ = recv_matching_event(&mut watch, |e| e.state.is_conflict())
        .await
        .unwrap();

    // Chunked MOVE forced 412 -> Conflict + cleanup
    server
        .lock()
        .faults
        .push_back(InjectedFault::Force412OnMove);
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![9_u8; 24]),
            WriteCondition::IfMatch(v1.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(err.is_conflict());
    let _ = recv_matching_event(&mut watch, |e| e.state.is_conflict())
        .await
        .unwrap();

    // DELETE with stale expected_version -> Conflict + event
    let err = backend.delete_blob(&addr, Some(&stale)).await.unwrap_err();
    assert!(err.is_conflict());
    let _ = recv_matching_event(&mut watch, |e| e.state.is_conflict())
        .await
        .unwrap();

    // DELETE with matching version succeeds; subsequent DELETE returns NotFound
    backend.delete_blob(&addr, Some(&v1.version)).await.unwrap();
    assert!(matches!(
        backend.delete_blob(&addr, None).await,
        Err(StorageError::NotFound { .. })
    ));
}

// ============================================================================
// Scenario 7: Bearer TokenProvider Single-Flight 401 Refresh & Fail-Closed
// ============================================================================

struct RotatingBearerProvider {
    current: Mutex<String>,
    next_after_refresh: String,
    refresh_calls: AtomicUsize,
}

impl BearerTokenProvider for RotatingBearerProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        Box::pin(async move {
            let tok = self
                .current
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            BearerToken::new(tok)
        })
    }

    fn refresh_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.current.lock().unwrap_or_else(PoisonError::into_inner);
            guard.clone_from(&self.next_after_refresh);
            BearerToken::new(guard.clone())
        })
    }
}

#[tokio::test]
async fn bearer_token_provider_refreshes_single_flight_on_401_and_persistent_401_fails_closed() {
    let fresh_token = "nc-oauth-fresh-token-999";
    let server = MockDavServer::start("", "alice", &format!("Bearer {fresh_token}"))
        .await
        .unwrap();

    let provider = Arc::new(RotatingBearerProvider {
        current: Mutex::new("nc-oauth-expired-token-111".to_owned()),
        next_after_refresh: fresh_token.to_owned(),
        refresh_calls: AtomicUsize::new(0),
    });

    let cfg = NextcloudWebDavConfig::with_bearer_provider(
        &server.base_url,
        "alice",
        Arc::clone(&provider) as Arc<dyn BearerTokenProvider>,
    )
    .with_allow_insecure_http(true);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_bearer_01").unwrap();

    // First mount hits 401 on expired token, refreshes once, and succeeds.
    backend.mount_workspace(&ws).await.unwrap();
    assert_eq!(provider.refresh_calls.load(Ordering::SeqCst), 1);

    // Expire again and fire 4 concurrent list_blobs calls -> single-flight refresh executes ONCE!
    {
        *provider
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = "nc-oauth-expired-token-222".to_owned();
    }
    let (r1, r2, r3, r4) = tokio::join!(
        backend.list_blobs(&ws),
        backend.list_blobs(&ws),
        backend.list_blobs(&ws),
        backend.list_blobs(&ws),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok() && r4.is_ok());
    assert_eq!(provider.refresh_calls.load(Ordering::SeqCst), 2);

    // Persistent 401 on Basic Auth fails immediately with 1 attempt (no retry loop) and zero leak.
    let bad_secret = "wrong-app-password-leak-check";
    let bad_cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", bad_secret)
        .with_allow_insecure_http(true);
    let bad_backend = NextcloudWebDavBackend::new(bad_cfg).unwrap();
    let before = server.lock().recorded.len();
    let err = bad_backend.mount_workspace(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(server.lock().recorded.len() - before, 1);
    assert!(!err.to_string().contains(bad_secret));

    // Persistent 401 on Bearer refreshes once then fails closed without looping.
    let bad_token = "still-invalid-bearer-token-888";
    let bad_bearer_cfg = NextcloudWebDavConfig::new(
        &server.base_url,
        "alice",
        NextcloudWebDavAuth::bearer_token(BearerToken::new(bad_token).unwrap()),
    )
    .with_allow_insecure_http(true);
    let bad_bearer_backend = NextcloudWebDavBackend::new(bad_bearer_cfg).unwrap();
    let before = server.lock().recorded.len();
    let err = bad_bearer_backend.mount_workspace(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(server.lock().recorded.len() - before, 2);
    assert!(!err.to_string().contains(bad_token));
}

// ============================================================================
// Scenario 8: watch_sync_state Polling Diffs, Conflicts, Outage & Recovery
// ============================================================================

#[tokio::test]
async fn watch_sync_state_emits_create_modify_delete_conflict_outage_and_recovery() {
    let auth = basic_auth_value("alice", "pw-watch");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-watch")
        .with_allow_insecure_http(true)
        .with_watch_interval(Duration::from_millis(30))
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_watch_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let mut watch = backend.watch_sync_state(&ws).await.unwrap();
    let ws_path = format!("/remote.php/dav/files/alice/Veil/{}", ws.as_str());

    // 1. Remote create
    {
        let mut s = server.lock();
        s.blobs.insert(
            format!("{ws_path}/blob_remote"),
            StoredBlob {
                bytes: b"hello".to_vec(),
                etag: "remote-v1".to_owned(),
                last_modified: "Mon, 08 Dec 2026 12:00:00 GMT".to_owned(),
            },
        );
    }
    let created = recv_matching_event(&mut watch, |e| {
        e.blob_id.as_ref().map(BlobId::as_str) == Some("blob_remote")
            && e.version.as_ref().map(VersionToken::as_str) == Some("remote-v1")
    })
    .await
    .unwrap();
    assert!(created.state.is_synced());

    // 2. Remote modify (ETag change)
    {
        let mut s = server.lock();
        s.blobs
            .get_mut(&format!("{ws_path}/blob_remote"))
            .unwrap()
            .etag = "remote-v2".to_owned();
    }
    let modified = recv_matching_event(&mut watch, |e| {
        e.blob_id.as_ref().map(BlobId::as_str) == Some("blob_remote")
            && e.version.as_ref().map(VersionToken::as_str) == Some("remote-v2")
    })
    .await
    .unwrap();
    assert!(modified.state.is_synced());

    // 3. Remote conflict copy appears
    {
        let mut s = server.lock();
        s.blobs.insert(
            format!("{ws_path}/blob_remote_conflict-20261208-130000"),
            StoredBlob {
                bytes: b"diverged".to_vec(),
                etag: "conflict-v1".to_owned(),
                last_modified: "Mon, 08 Dec 2026 13:00:00 GMT".to_owned(),
            },
        );
    }
    let conflict_evt = recv_matching_event(&mut watch, |e| e.state.is_conflict())
        .await
        .unwrap();
    assert_eq!(
        conflict_evt.blob_id.as_ref().map(BlobId::as_str),
        Some("blob_remote")
    );
    assert_eq!(
        conflict_evt
            .conflict
            .as_ref()
            .and_then(|c| c.conflicting_blob_id.as_ref())
            .map(BlobId::as_str),
        Some("blob_remote_conflict-20261208-130000")
    );

    // 4. Remote delete
    {
        let mut s = server.lock();
        s.blobs.remove(&format!("{ws_path}/blob_remote"));
    }
    let deleted = recv_matching_event(&mut watch, |e| {
        e.blob_id.as_ref().map(BlobId::as_str) == Some("blob_remote") && e.version.is_none()
    })
    .await
    .unwrap();
    assert!(deleted.state.is_synced());

    // 5. Transient 503 outage -> SyncState::Offline, followed by recovery -> SyncState::Synced
    server.lock().force_outage_503 = true;
    let offline = recv_matching_event(&mut watch, |e| e.blob_id.is_none() && e.state.is_offline())
        .await
        .unwrap();
    assert!(offline.state.is_offline());

    server.lock().force_outage_503 = false;
    let recovered = recv_matching_event(&mut watch, |e| e.blob_id.is_none() && e.state.is_synced())
        .await
        .unwrap();
    assert!(recovered.state.is_synced());

    // 6. Clean cancellation on unmount
    backend.unmount_workspace(&ws).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), watch.next_event())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn reconcile_workspace_detects_legacy_non_opaque_conflict_and_resolution() {
    let auth = basic_auth_value("alice", "pw-reconcile");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();
    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-reconcile")
        .with_allow_insecure_http(true);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_reconcile_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_legacy").unwrap());
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"base".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    let conflict_key = format!(
        "/remote.php/dav/files/alice/Veil/{}/blob_legacy%20(conflicted%20copy%202026-12-08)",
        ws.as_str()
    );
    server.lock().blobs.insert(
        conflict_key.clone(),
        StoredBlob {
            bytes: b"legacy-conflict".to_vec(),
            etag: "legacy-etag".to_owned(),
            last_modified: "Mon, 08 Dec 2026 14:00:00 GMT".to_owned(),
        },
    );

    let events = backend.reconcile_workspace(&ws).await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.state.is_conflict() && e.blob_id.as_ref() == Some(&addr.blob_id))
    );

    server.lock().blobs.remove(&conflict_key);
    let cleared = backend.reconcile_workspace(&ws).await.unwrap();
    assert!(
        cleared
            .iter()
            .any(|e| e.state.is_synced() && e.blob_id.as_ref() == Some(&addr.blob_id))
    );
}

// ============================================================================
// Scenario 9: 429 Retry-After Capping & 503 Exponential Backoff
// ============================================================================

#[tokio::test]
async fn rate_limit_429_caps_retry_after_and_503_retries_exponentially() {
    let auth = basic_auth_value("alice", "pw-retry");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-retry")
        .with_allow_insecure_http(true)
        .with_max_retries(3)
        .with_backoff(Duration::from_millis(5), Duration::from_millis(25));
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_retry_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Inject huge delta-seconds Retry-After (999999s) + RFC 2822 future Retry-After + 503.
    let future_http_date = (Utc::now() + ChronoDuration::hours(2)).to_rfc2822();
    {
        let mut s = server.lock();
        s.faults.push_back(InjectedFault::Status {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some("999999".to_owned()),
        });
        s.faults.push_back(InjectedFault::Status {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(future_http_date),
        });
        s.faults.push_back(InjectedFault::Status {
            status: StatusCode::SERVICE_UNAVAILABLE,
            retry_after: None,
        });
    }

    let started = Instant::now();
    let list = backend.list_blobs(&ws).await.unwrap();
    assert_eq!(list.len(), 0);
    // Must finish quickly because Retry-After was strictly clamped to max_backoff=25ms!
    assert!(started.elapsed() < Duration::from_secs(2));

    // Exhausting max_retries=3 (4 consecutive 503s) fails cleanly with Offline.
    {
        let mut s = server.lock();
        for _ in 0..4 {
            s.faults.push_back(InjectedFault::Status {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: None,
            });
        }
    }
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::Offline(_)));
}

// ============================================================================
// Scenario 10: Security Invariants (Redirects, HTTPS/Loopback, CR/LF ETag, Redaction)
// ============================================================================

#[tokio::test]
async fn security_invariants_block_redirects_insecure_http_crlf_etag_and_secret_leaks() {
    let app_secret = "ultra-secret-app-pw-do-not-leak";
    let auth = basic_auth_value("alice", app_secret);
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    // 1. HTTPS-only default blocks loopback http:// unless explicitly opted in.
    let default_http =
        NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", app_secret);
    assert!(NextcloudWebDavBackend::new(default_http).is_err());

    // 2. Non-loopback http:// blocked EVEN when allow_insecure_http=true.
    let wan_http =
        NextcloudWebDavConfig::with_app_password("http://cloud.example.com", "alice", app_secret)
            .with_allow_insecure_http(true);
    assert!(NextcloudWebDavBackend::new(wan_http).is_err());

    // 3. Embedded URL credentials rejected without leaking secret.
    let embedded = NextcloudWebDavConfig::with_app_password(
        "https://alice:embedded-secret@cloud.example.com",
        "alice",
        app_secret,
    );
    let err = NextcloudWebDavBackend::new(embedded).unwrap_err();
    assert!(!err.to_string().contains("embedded-secret"));

    // 4. Redirect trap server: 302 and 307 MUST fail closed with ZERO requests to target!
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = Arc::clone(&trap_hits);
    let trap_app = Router::new().fallback(move |_req: Request<Body>| {
        let hits = Arc::clone(&trap_hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let (trap_tx, trap_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(trap_listener, trap_app)
            .with_graceful_shutdown(async {
                let _ = trap_rx.await;
            })
            .await;
    });

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", app_secret)
        .with_allow_insecure_http(true);
    let backend = NextcloudWebDavBackend::new(cfg.clone()).unwrap();
    let ws = WorkspaceId::new("ws_sec_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    for redirect_status in [StatusCode::FOUND, StatusCode::TEMPORARY_REDIRECT] {
        server.lock().faults.push_back(InjectedFault::Redirect {
            status: redirect_status,
            location: format!("http://{trap_addr}/steal-auth"),
        });
        let err = backend.list_blobs(&ws).await.unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable(_)));
        assert!(!err.to_string().contains(app_secret));
    }
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect target server must receive ZERO requests"
    );
    let _ = trap_tx.send(());

    // 5. CR/LF or malformed ETag returned by server in PROPFIND or GET rejected with InvalidVersionToken.
    server
        .lock()
        .faults
        .push_back(InjectedFault::RawPropfindBody(
            format!(
                r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/remote.php/dav/files/alice/Veil/{}/blob_bad_etag</d:href><d:propstat><d:prop><d:getetag>&quot;evil&#13;&#10;X-Injected:1&quot;</d:getetag><d:getcontentlength>4</d:getcontentlength><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                ws.as_str()
            )
            .into_bytes(),
        ));
    let etag_err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(etag_err, StorageError::InvalidVersionToken(_)));

    let bad_get_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_bad_get_etag").unwrap());
    backend
        .put_blob_atomic(
            &bad_get_addr,
            BlobStream::from_bytes(b"data".to_vec()),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    server.lock().bad_etag_on_get = Some("\"unclosed-etag".to_owned());
    let get_etag_err = backend.get_blob(&bad_get_addr).await.unwrap_err();
    assert!(matches!(get_etag_err, StorageError::InvalidVersionToken(_)));
    server.lock().bad_etag_on_get = None;

    // 6. Zero credential leakage in Debug output for config & backend.
    let cfg_debug = format!("{cfg:?}");
    let backend_debug = format!("{backend:?}");
    assert!(!cfg_debug.contains(app_secret));
    assert!(!cfg_debug.contains(&auth));
    assert!(!backend_debug.contains(app_secret));
    assert!(!backend_debug.contains(&auth));
}

// ============================================================================
// Scenario 11: Watch Cancellation on Drop / Unmount & SyncEventStream Shutdown
// ============================================================================

fn count_method(server: &MockDavServer, method: &str) -> usize {
    server
        .lock()
        .recorded
        .iter()
        .filter(|r| r.method == method)
        .count()
}

#[tokio::test]
async fn drop_backend_cancels_hanging_watch_propfind_and_closes_sync_event_stream() {
    let auth = basic_auth_value("alice", "pw-watch-drop");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    // (a) Dropping NextcloudWebDavBackend without unmounting closes active SyncEventStream with Ok(None).
    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-watch-drop")
        .with_allow_insecure_http(true)
        .with_watch_interval(Duration::from_millis(15))
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_drop_stream").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let mut stream = backend.watch_sync_state(&ws).await.unwrap();
    // Wait for at least one watch poll beyond the initial mount PROPFIND.
    let poll_deadline = Instant::now() + Duration::from_secs(2);
    while count_method(&server, "PROPFIND") < 2 && Instant::now() < poll_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(count_method(&server, "PROPFIND") >= 2);

    drop(backend);
    let stream_res = timeout(Duration::from_secs(1), stream.next_event()).await;
    assert!(
        matches!(stream_res, Ok(None)),
        "dropping backend must close active SyncEventStream cleanly, got {stream_res:?}"
    );

    // (b) Dropping NextcloudWebDavBackend mid-hanging-PROPFIND cancels the server handler promptly
    //     (far below the 10-second request_timeout).
    let hang_cfg =
        NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-watch-drop")
            .with_allow_insecure_http(true)
            .with_watch_interval(Duration::from_millis(15))
            .with_request_timeout(Duration::from_secs(10))
            .with_max_retries(0);
    let hang_backend = NextcloudWebDavBackend::new(hang_cfg).unwrap();
    let ws_hang = WorkspaceId::new("ws_drop_hang").unwrap();
    hang_backend.mount_workspace(&ws_hang).await.unwrap();

    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (_release_tx, release_rx) = oneshot::channel();
    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let cancelled_notify = Arc::new(Notify::new());
    server.lock().gate = Some(RequestGate {
        method: "PROPFIND".to_owned(),
        path_suffix: String::new(),
        arrived_tx: Some(arrived_tx),
        release_rx,
        cancelled_flag: Some(Arc::clone(&cancelled_flag)),
        cancelled_notify: Some(Arc::clone(&cancelled_notify)),
    });

    let mut hang_stream = hang_backend.watch_sync_state(&ws_hang).await.unwrap();
    timeout(Duration::from_secs(2), arrived_rx)
        .await
        .unwrap()
        .unwrap();

    drop(hang_backend);
    // Active stream must also resolve to Ok(None) while PROPFIND was hanging.
    let hang_stream_res = timeout(Duration::from_secs(1), hang_stream.next_event()).await;
    assert!(matches!(hang_stream_res, Ok(None)));
    drop(hang_stream);

    if !cancelled_flag.load(Ordering::SeqCst) {
        let _ = timeout(Duration::from_secs(1), cancelled_notify.notified()).await;
    }
    assert!(
        cancelled_flag.load(Ordering::SeqCst),
        "dropping backend mid-hanging-PROPFIND must abort the in-flight server handler promptly"
    );
}

#[tokio::test]
async fn unmount_mid_503_with_and_without_drop_produces_zero_additional_propfind_retries() {
    let auth = basic_auth_value("alice", "pw-watch-503");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-watch-503")
        .with_allow_insecure_http(true)
        .with_watch_interval(Duration::from_millis(15))
        .with_max_retries(3)
        .with_backoff(Duration::from_millis(20), Duration::from_millis(40));
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();

    // (a) Unmount ONLY (keeping backend alive) mid-503 -> 0 additional PROPFIND retries.
    let ws1 = WorkspaceId::new("ws_unmount_only_503").unwrap();
    backend.mount_workspace(&ws1).await.unwrap();

    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    server.lock().gate = Some(RequestGate {
        method: "PROPFIND".to_owned(),
        path_suffix: String::new(),
        arrived_tx: Some(arrived_tx),
        release_rx,
        cancelled_flag: None,
        cancelled_notify: None,
    });

    let mut stream1 = backend.watch_sync_state(&ws1).await.unwrap();
    timeout(Duration::from_secs(2), arrived_rx)
        .await
        .unwrap()
        .unwrap();

    let count_at_unmount = count_method(&server, "PROPFIND");
    server.lock().force_outage_503 = true;
    backend.unmount_workspace(&ws1).await.unwrap();
    let _ = release_tx.send(());

    assert!(matches!(
        timeout(Duration::from_secs(1), stream1.next_event()).await,
        Ok(None)
    ));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        count_method(&server, "PROPFIND"),
        count_at_unmount,
        "unmounting workspace mid-503 must produce 0 additional PROPFIND retries"
    );

    // (b) Unmount + drop backend mid-503 -> 0 additional PROPFIND retries.
    server.lock().force_outage_503 = false;
    let ws2 = WorkspaceId::new("ws_unmount_drop_503").unwrap();
    backend.mount_workspace(&ws2).await.unwrap();

    let (drop_arrived_tx, drop_arrived_rx) = oneshot::channel();
    let (drop_release_tx, drop_release_rx) = oneshot::channel();
    server.lock().gate = Some(RequestGate {
        method: "PROPFIND".to_owned(),
        path_suffix: String::new(),
        arrived_tx: Some(drop_arrived_tx),
        release_rx: drop_release_rx,
        cancelled_flag: None,
        cancelled_notify: None,
    });

    let stream2 = backend.watch_sync_state(&ws2).await.unwrap();
    timeout(Duration::from_secs(2), drop_arrived_rx)
        .await
        .unwrap()
        .unwrap();

    let count_at_drop = count_method(&server, "PROPFIND");
    server.lock().force_outage_503 = true;
    backend.unmount_workspace(&ws2).await.unwrap();
    drop(stream2);
    drop(backend);
    let _ = drop_release_tx.send(());

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        count_method(&server, "PROPFIND"),
        count_at_drop,
        "unmounting and dropping backend mid-503 must produce 0 additional PROPFIND retries"
    );
}

// ============================================================================
// Scenario 12: Chunked Upload v2 Future-Drop Cancellation RAII Cleanup
// ============================================================================

struct ChannelByteStream {
    rx: mpsc::Receiver<Result<Vec<u8>, StorageError>>,
}

impl AsyncByteStream for ChannelByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        self.rx.poll_recv(cx)
    }
}

async fn wait_for_upload_cleanup(server: &MockDavServer, expected_cleaned: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let done = {
            let s = server.lock();
            s.cleaned_upload_dirs.len() >= expected_cleaned && s.uploads.is_empty()
        };
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.lock().cleaned_upload_dirs.len(), expected_cleaned);
    assert!(server.lock().uploads.is_empty());
}

#[tokio::test]
async fn chunked_upload_v2_future_drop_cancellation_cleans_up_staging_and_preserves_target() {
    let auth = basic_auth_value("alice", "pw-cancel");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-cancel")
        .with_allow_insecure_http(true)
        .with_chunk_threshold_bytes(16)
        .with_chunk_size_bytes(16)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_cancel_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_cancel_target").unwrap());
    let orig_bytes = b"original-untouched-ciphertext".to_vec();
    let orig_meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(orig_bytes.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let move_count_before = count_method(&server, "MOVE");

    // (a) Mid-stream future drop after chunks 00001 & 00002 uploaded.
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, StorageError>>(4);
    tx.send(Ok(vec![0x11_u8; 16])).await.unwrap();
    tx.send(Ok(vec![0x22_u8; 16])).await.unwrap();
    let stream = BlobStream::from_stream(ChannelByteStream { rx });

    let backend_a = backend.clone();
    let addr_a = addr.clone();
    let cond_a = WriteCondition::IfMatch(orig_meta.version.clone());
    let task_a = tokio::spawn(async move {
        let _ = backend_a.put_blob_atomic(&addr_a, stream, cond_a).await;
    });

    let upload_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < upload_deadline {
        let has_chunk2 = server
            .lock()
            .uploads
            .values()
            .any(|chunks| chunks.contains_key("00002"));
        if has_chunk2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        server
            .lock()
            .uploads
            .values()
            .any(|chunks| chunks.contains_key("00002"))
    );

    // Abort task to drop the put_blob_atomic future and trigger ChunkedUploadCleanupGuard::drop.
    task_a.abort();
    let _ = task_a.await;
    drop(tx);
    wait_for_upload_cleanup(&server, 1).await;

    // (b) Mid-HTTP-PUT future drop while chunk 00002 PUT is gated on the server.
    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    server.lock().gate = Some(RequestGate {
        method: "PUT".to_owned(),
        path_suffix: "/00002".to_owned(),
        arrived_tx: Some(arrived_tx),
        release_rx,
        cancelled_flag: None,
        cancelled_notify: None,
    });

    let backend_b = backend.clone();
    let addr_b = addr.clone();
    let cond_b = WriteCondition::IfMatch(orig_meta.version.clone());
    let task_b = tokio::spawn(async move {
        let _ = backend_b
            .put_blob_atomic(&addr_b, BlobStream::from_bytes(vec![0xAA_u8; 48]), cond_b)
            .await;
    });

    timeout(Duration::from_secs(2), arrived_rx)
        .await
        .unwrap()
        .unwrap();
    task_b.abort();
    let _ = task_b.await;
    let _ = release_tx.send(());
    wait_for_upload_cleanup(&server, 2).await;

    assert_eq!(
        count_method(&server, "MOVE"),
        move_count_before,
        "cancelled chunked uploads must never send MOVE"
    );

    // Target blob bytes and version token must remain completely untouched.
    let still_orig = backend.get_blob(&addr).await.unwrap();
    assert_eq!(still_orig.metadata.version, orig_meta.version);
    assert_eq!(still_orig.stream.collect_all().await.unwrap(), orig_bytes);
}

// ============================================================================
// Scenario 14: RFC 4918 MOVE Preconditions, Concurrent ETag Race & Up-Front Validation
// ============================================================================

struct CountingPullStream {
    pulls: Arc<AtomicUsize>,
    payload: Option<Vec<u8>>,
}

impl AsyncByteStream for CountingPullStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        self.pulls.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(self.payload.take().map(Ok))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chunked_upload_v2_rfc4918_move_preconditions_concurrent_race_and_upfront_validation() {
    let auth = basic_auth_value("alice", "pw-rfc4918");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-rfc4918")
        .with_allow_insecure_http(true)
        .with_chunk_threshold_bytes(16)
        .with_chunk_size_bytes(10)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_rfc4918_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_occ").unwrap());

    // M2: Invalid WriteCondition::IfMatch token fails immediately BEFORE polling BlobStream!
    let pulls = Arc::new(AtomicUsize::new(0));
    let invalid_tok = VersionToken::new("bad\"etag").unwrap();
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_stream(CountingPullStream {
                pulls: Arc::clone(&pulls),
                payload: Some(vec![0x11_u8; 32]),
            }),
            WriteCondition::IfMatch(invalid_tok),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::InvalidVersionToken(_)));
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        0,
        "invalid WriteCondition::IfMatch must fail before polling BlobStream"
    );

    // 1. IfNotExists -> Overwrite: F only (no If-None-Match, no If-Match, no If)
    let v1_bytes = vec![0xA1_u8; 24];
    let v1 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(v1_bytes.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    {
        let s = server.lock();
        let mv = s
            .recorded
            .iter()
            .rev()
            .find(|r| r.method == "MOVE")
            .unwrap();
        assert_eq!(header_str(&mv.headers, "overwrite").as_deref(), Some("F"));
        assert!(header_str(&mv.headers, IF_NONE_MATCH.as_str()).is_none());
        assert!(header_str(&mv.headers, IF_MATCH.as_str()).is_none());
        assert!(header_str(&mv.headers, "if").is_none());
    }

    // 2. IfMatch(v1) -> Overwrite: T + RFC 4918 destination tagged-list `If: <dest> (["<etag>"])`
    let v2_bytes = vec![0xB2_u8; 28];
    let v2 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(v2_bytes.clone()),
            WriteCondition::IfMatch(v1.version.clone()),
        )
        .await
        .unwrap();
    assert_ne!(v2.version, v1.version);
    {
        let s = server.lock();
        let mv = s
            .recorded
            .iter()
            .rev()
            .find(|r| r.method == "MOVE")
            .unwrap();
        assert_eq!(header_str(&mv.headers, "overwrite").as_deref(), Some("T"));
        assert!(header_str(&mv.headers, IF_MATCH.as_str()).is_none());
        assert!(header_str(&mv.headers, IF_NONE_MATCH.as_str()).is_none());
        let expected_dest = format!(
            "{}/remote.php/dav/files/alice/Veil/{}/{}",
            server.base_url,
            ws.as_str(),
            addr.blob_id.as_str()
        );
        let expected_if = format!("<{expected_dest}> ([\"{}\"])", v1.version.as_str());
        assert_eq!(
            header_str(&mv.headers, "if").as_deref(),
            Some(expected_if.as_str())
        );
    }

    // 3. Any -> Overwrite: T with NO If/If-Match/If-None-Match
    let v3_bytes = vec![0xC3_u8; 22];
    let v3 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(v3_bytes.clone()),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    {
        let s = server.lock();
        let mv = s
            .recorded
            .iter()
            .rev()
            .find(|r| r.method == "MOVE")
            .unwrap();
        assert_eq!(header_str(&mv.headers, "overwrite").as_deref(), Some("T"));
        assert!(header_str(&mv.headers, IF_MATCH.as_str()).is_none());
        assert!(header_str(&mv.headers, IF_NONE_MATCH.as_str()).is_none());
        assert!(header_str(&mv.headers, "if").is_none());
    }

    // 4. Concurrent ETag race between preflight check and MOVE /.file:
    //    Gate chunk 00001 PUT, mutate target blob on server while upload is in flight,
    //    then release gate -> MOVE /.file fails with 412 via `If` header and triggers DELETE cleanup.
    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    server.lock().gate = Some(RequestGate {
        method: "PUT".to_owned(),
        path_suffix: "/00001".to_owned(),
        arrived_tx: Some(arrived_tx),
        release_rx,
        cancelled_flag: None,
        cancelled_notify: None,
    });

    let backend_race = backend.clone();
    let addr_race = addr.clone();
    let expected_v3 = v3.version.clone();
    let race_handle = tokio::spawn(async move {
        backend_race
            .put_blob_atomic(
                &addr_race,
                BlobStream::from_bytes(vec![0xD4_u8; 30]),
                WriteCondition::IfMatch(expected_v3),
            )
            .await
    });

    timeout(Duration::from_secs(2), arrived_rx)
        .await
        .unwrap()
        .unwrap();

    // Concurrent writer updates the target blob on the server after preflight passed!
    let concurrent_bytes = vec![0xEE_u8; 12];
    let blob_path = format!(
        "/remote.php/dav/files/alice/Veil/{}/{}",
        ws.as_str(),
        addr.blob_id.as_str()
    );
    {
        let mut s = server.lock();
        s.blobs.insert(
            blob_path,
            StoredBlob {
                bytes: concurrent_bytes.clone(),
                etag: "concurrent-winner-etag".to_owned(),
                last_modified: "Mon, 08 Dec 2026 12:05:00 GMT".to_owned(),
            },
        );
    }
    let _ = release_tx.send(());

    let race_err = race_handle.await.unwrap().unwrap_err();
    assert!(
        race_err.is_conflict(),
        "expected Conflict, got {race_err:?}"
    );
    assert_eq!(server.lock().uploads.len(), 0);
    assert_eq!(server.lock().cleaned_upload_dirs.len(), 1);

    let winner = backend.get_blob(&addr).await.unwrap();
    assert_eq!(winner.metadata.version.as_str(), "concurrent-winner-etag");
    assert_eq!(winner.stream.collect_all().await.unwrap(), concurrent_bytes);
}

// ============================================================================
// Scenario 15: RetryPolicy — Never Retry Mutating Ops on Ambiguous 500/502/504
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn retry_policy_never_retries_mutating_ops_on_ambiguous_5xx_and_zero_retry_cleanup() {
    let auth = basic_auth_value("alice", "pw-retry-policy");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg =
        NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-retry-policy")
            .with_allow_insecure_http(true)
            .with_chunk_threshold_bytes(16)
            .with_chunk_size_bytes(10)
            .with_max_retries(3)
            .with_backoff(Duration::from_millis(5), Duration::from_millis(15));
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_retry_policy").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_retry").unwrap());

    // 1. Target simple PUT must NOT retry on 500, 502, or 504 (exactly 1 attempt each).
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::GATEWAY_TIMEOUT,
    ] {
        let before = count_method(&server, "PUT");
        server.lock().faults.push_back(InjectedFault::FailMethod {
            method: "PUT".to_owned(),
            path_contains: Some(addr.blob_id.as_str().to_owned()),
            status,
            retry_after: None,
        });
        let err = backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(b"small".to_vec()),
                WriteCondition::Any,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::Offline(_) | StorageError::BackendUnavailable(_)
            ),
            "unexpected error for PUT {status}: {err:?}"
        );
        assert_eq!(
            count_method(&server, "PUT") - before,
            1,
            "target PUT must NEVER retry on ambiguous {status}"
        );
    }

    // 2. Target simple PUT DOES retry on 429 and 503.
    server.lock().faults.push_back(InjectedFault::FailMethod {
        method: "PUT".to_owned(),
        path_contains: Some(addr.blob_id.as_str().to_owned()),
        status: StatusCode::TOO_MANY_REQUESTS,
        retry_after: Some("0".to_owned()),
    });
    server.lock().faults.push_back(InjectedFault::FailMethod {
        method: "PUT".to_owned(),
        path_contains: Some(addr.blob_id.as_str().to_owned()),
        status: StatusCode::SERVICE_UNAVAILABLE,
        retry_after: None,
    });
    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"small-ok".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    // 3. Target MOVE /.file must NOT retry on 502 or 504 (exactly 1 MOVE attempt), AND
    //    best-effort staging DELETE cleanup must make at most 1 attempt even if server returns 503!
    for status in [StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT] {
        let move_before = count_method(&server, "MOVE");
        let del_before = count_method(&server, "DELETE");
        {
            let mut s = server.lock();
            s.faults.push_back(InjectedFault::FailMethod {
                method: "MOVE".to_owned(),
                path_contains: Some("/.file".to_owned()),
                status,
                retry_after: None,
            });
            s.faults.push_back(InjectedFault::FailMethod {
                method: "DELETE".to_owned(),
                path_contains: Some("/remote.php/dav/uploads/".to_owned()),
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: None,
            });
        }
        let err = backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(vec![0x55_u8; 24]),
                WriteCondition::Any,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::Offline(_)));
        assert_eq!(
            count_method(&server, "MOVE") - move_before,
            1,
            "MOVE /.file must NEVER retry on ambiguous {status}"
        );
        assert_eq!(
            count_method(&server, "DELETE") - del_before,
            1,
            "best-effort staging DELETE cleanup must run with zero retries (M1)"
        );
    }

    // 4. Target DELETE must NOT retry on 502 or 504 (exactly 1 attempt each).
    for status in [StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT] {
        let before = count_method(&server, "DELETE");
        server.lock().faults.push_back(InjectedFault::FailMethod {
            method: "DELETE".to_owned(),
            path_contains: Some(addr.blob_id.as_str().to_owned()),
            status,
            retry_after: None,
        });
        let err = backend
            .delete_blob(&addr, Some(&meta.version))
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::Offline(_)));
        assert_eq!(
            count_method(&server, "DELETE") - before,
            1,
            "target DELETE must NEVER retry on ambiguous {status}"
        );
    }

    // 5. Idempotent GET, PROPFIND, and chunk staging PUT DO retry on 502 and 504!
    server.lock().faults.push_back(InjectedFault::FailMethod {
        method: "GET".to_owned(),
        path_contains: None,
        status: StatusCode::BAD_GATEWAY,
        retry_after: None,
    });
    let obj = backend.get_blob(&addr).await.unwrap();
    assert_eq!(obj.stream.collect_all().await.unwrap(), b"small-ok");

    server.lock().faults.push_back(InjectedFault::FailMethod {
        method: "PROPFIND".to_owned(),
        path_contains: None,
        status: StatusCode::GATEWAY_TIMEOUT,
        retry_after: None,
    });
    assert_eq!(backend.list_blobs(&ws).await.unwrap().len(), 1);

    server.lock().faults.push_back(InjectedFault::FailChunkPut {
        chunk_name: "00001".to_owned(),
        status: StatusCode::BAD_GATEWAY,
    });
    let chunked_ok = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![0x77_u8; 24]),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    assert_eq!(chunked_ok.size_bytes, 24);
}

// ============================================================================
// Scenario 16: Streaming Chunked-Transfer PROPFIND Byte Cap (No Content-Length)
// ============================================================================

#[tokio::test]
async fn streaming_chunked_propfind_enforces_byte_cap_without_content_length() {
    let auth = basic_auth_value("alice", "pw-stream-cap");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-stream-cap")
        .with_allow_insecure_http(true)
        .with_max_propfind_response_bytes(512)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_stream_cap").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Send 4 streaming chunks (200 bytes each = 800 bytes > 512 cap) with NO Content-Length header.
    let chunks = vec![
        b"<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\">".to_vec(),
        vec![b' '; 200],
        vec![b' '; 200],
        vec![b' '; 200],
        b"</d:multistatus>".to_vec(),
    ];
    server
        .lock()
        .faults
        .push_back(InjectedFault::StreamingChunkedPropfindBody(chunks));

    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(
        matches!(err, StorageError::BackendUnavailable(ref msg) if msg.contains("maximum allowed size")),
        "expected streaming PROPFIND cap error, got {err:?}"
    );
}

// ============================================================================
// Scenario 17: Exact Chunk Threshold & Chunk Size Boundaries
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chunk_threshold_and_chunk_size_exact_boundaries() {
    let auth = basic_auth_value("alice", "pw-bounds");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-bounds")
        .with_allow_insecure_http(true)
        .with_chunk_threshold_bytes(16)
        .with_chunk_size_bytes(8)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_bounds_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // 1. len == threshold (16) -> simple PUT (0 upload staging requests)
    let exact_thresh: Vec<u8> = (0_u8..16).collect();
    let addr_eq = BlobAddress::new(ws.clone(), BlobId::new("blob_eq_thresh").unwrap());
    let move_before = count_method(&server, "MOVE");
    let meta_eq = backend
        .put_blob_atomic(
            &addr_eq,
            BlobStream::from_bytes_chunked(&exact_thresh, 5),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta_eq.size_bytes, 16);
    assert_eq!(
        count_method(&server, "MOVE"),
        move_before,
        "len == threshold must use simple PUT, not Chunked Upload v2"
    );
    assert_eq!(
        backend
            .get_blob(&addr_eq)
            .await
            .unwrap()
            .stream
            .collect_all()
            .await
            .unwrap(),
        exact_thresh
    );

    // 2. len == threshold + 1 (17) -> Chunked Upload v2 with 3 chunks (8 + 8 + 1)
    let plus_one: Vec<u8> = (0_u8..17).collect();
    let addr_p1 = BlobAddress::new(ws.clone(), BlobId::new("blob_plus_one").unwrap());
    let rec_before = server.lock().recorded.len();
    let meta_p1 = backend
        .put_blob_atomic(
            &addr_p1,
            BlobStream::from_bytes_chunked(&plus_one, 4),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta_p1.size_bytes, 17);
    {
        let s = server.lock();
        let chunk_puts = s.recorded[rec_before..]
            .iter()
            .filter(|r| r.method == "PUT" && r.path.contains("/remote.php/dav/uploads/"))
            .count();
        assert_eq!(chunk_puts, 3, "17 bytes / 8-byte chunks must send 3 chunks");
    }
    assert_eq!(
        backend
            .get_blob(&addr_p1)
            .await
            .unwrap()
            .stream
            .collect_all()
            .await
            .unwrap(),
        plus_one
    );

    // 3. len == 2 * chunk_size (32 bytes with chunk_size=16, threshold=16) -> exactly 2 chunks (16 + 16)
    let cfg_exact_2x =
        NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-bounds")
            .with_allow_insecure_http(true)
            .with_chunk_threshold_bytes(16)
            .with_chunk_size_bytes(16)
            .with_max_retries(0);
    let backend_2x = NextcloudWebDavBackend::new(cfg_exact_2x).unwrap();
    backend_2x.mount_workspace(&ws).await.unwrap();

    let exact_2x: Vec<u8> = (0_u8..32).collect();
    let addr_2x = BlobAddress::new(ws.clone(), BlobId::new("blob_2x_chunk").unwrap());
    let rec_before_2x = server.lock().recorded.len();
    let meta_2x = backend_2x
        .put_blob_atomic(
            &addr_2x,
            BlobStream::from_bytes_chunked(&exact_2x, 7),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta_2x.size_bytes, 32);
    {
        let s = server.lock();
        let chunk_puts = s.recorded[rec_before_2x..]
            .iter()
            .filter(|r| r.method == "PUT" && r.path.contains("/remote.php/dav/uploads/"))
            .count();
        assert_eq!(
            chunk_puts, 2,
            "32 bytes / 16-byte chunks (len == 2 * chunk_size) must send exactly 2 chunks"
        );
    }
    assert_eq!(
        backend_2x
            .get_blob(&addr_2x)
            .await
            .unwrap()
            .stream
            .collect_all()
            .await
            .unwrap(),
        exact_2x
    );
}

// ============================================================================
// Scenario 18: Reject Non-Collection Workspace Root & Omitted Workspace Entry (M3)
// ============================================================================

#[tokio::test]
async fn mount_workspace_rejects_non_collection_and_omitted_workspace_root() {
    let auth = basic_auth_value("alice", "pw-noncol");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg = NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-noncol")
        .with_allow_insecure_http(true)
        .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();

    // 1. Regular file already occupies workspace path -> MKCOL returns 405, PROPFIND Depth: 1
    //    returns non-collection entry -> mount_workspace MUST fail closed!
    let ws_file = WorkspaceId::new("ws_is_a_file").unwrap();
    {
        let mut s = server.lock();
        s.collections
            .insert("/remote.php/dav/files/alice/Veil".to_owned());
        s.blobs.insert(
            "/remote.php/dav/files/alice/Veil/ws_is_a_file".to_owned(),
            StoredBlob {
                bytes: b"not-a-directory".to_vec(),
                etag: "file-etag".to_owned(),
                last_modified: "Mon, 08 Dec 2026 12:00:00 GMT".to_owned(),
            },
        );
    }
    let err = backend.mount_workspace(&ws_file).await.unwrap_err();
    assert!(
        matches!(err, StorageError::BackendUnavailable(ref msg) if msg.contains("non-collection")),
        "expected non-collection error, got {err:?}"
    );
    assert!(!backend.is_workspace_mounted(&ws_file).await.unwrap());

    // 2. PROPFIND Depth: 1 omits the expected workspace root entry -> mount_workspace fails closed!
    let ws_missing_root = WorkspaceId::new("ws_missing_root").unwrap();
    let bogus_propfind = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/Veil/other_ws/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;
    server
        .lock()
        .faults
        .push_back(InjectedFault::RawPropfindBody(bogus_propfind.to_vec()));
    let err = backend.mount_workspace(&ws_missing_root).await.unwrap_err();
    assert!(
        matches!(err, StorageError::BackendUnavailable(ref msg) if msg.contains("omitted")),
        "expected omitted workspace collection error, got {err:?}"
    );
    assert!(
        !backend
            .is_workspace_mounted(&ws_missing_root)
            .await
            .unwrap()
    );
}

// ============================================================================
// Scenario 19: Concurrent Workspace Polling Without Starvation (M4)
// ============================================================================

#[tokio::test]
async fn watch_sync_state_polls_workspaces_concurrently_without_starvation() {
    let auth = basic_auth_value("alice", "pw-concurrent-watch");
    let server = MockDavServer::start("", "alice", &auth).await.unwrap();

    let cfg =
        NextcloudWebDavConfig::with_app_password(&server.base_url, "alice", "pw-concurrent-watch")
            .with_allow_insecure_http(true)
            .with_watch_interval(Duration::from_millis(30))
            .with_max_retries(0);
    let backend = NextcloudWebDavBackend::new(cfg).unwrap();

    let ws_stalled = WorkspaceId::new("ws_watch_stalled").unwrap();
    let ws_healthy = WorkspaceId::new("ws_watch_healthy").unwrap();
    backend.mount_workspace(&ws_stalled).await.unwrap();
    backend.mount_workspace(&ws_healthy).await.unwrap();

    // Gate PROPFIND on ws_stalled so it hangs indefinitely.
    let (stalled_arrived_tx, stalled_arrived_rx) = oneshot::channel();
    let (stalled_release_tx, stalled_release_rx) = oneshot::channel();
    server.lock().gate = Some(RequestGate {
        method: "PROPFIND".to_owned(),
        path_suffix: "/ws_watch_stalled".to_owned(),
        arrived_tx: Some(stalled_arrived_tx),
        release_rx: stalled_release_rx,
        cancelled_flag: None,
        cancelled_notify: None,
    });

    let _watch_stalled = backend.watch_sync_state(&ws_stalled).await.unwrap();
    let mut watch_healthy = backend.watch_sync_state(&ws_healthy).await.unwrap();

    // Wait until ws_stalled's poll is actively stuck on the server gate.
    timeout(Duration::from_secs(2), stalled_arrived_rx)
        .await
        .unwrap()
        .unwrap();

    // While ws_stalled is completely hung, insert a remote blob into ws_healthy.
    let healthy_blob_path = "/remote.php/dav/files/alice/Veil/ws_watch_healthy/blob_live_01";
    server.lock().blobs.insert(
        healthy_blob_path.to_owned(),
        StoredBlob {
            bytes: b"live-event-while-sibling-stalled".to_vec(),
            etag: "live-etag-1".to_owned(),
            last_modified: "Mon, 08 Dec 2026 12:10:00 GMT".to_owned(),
        },
    );

    // ws_healthy MUST receive the SyncEvent promptly while ws_stalled is STILL blocked!
    let evt = recv_matching_event(&mut watch_healthy, |e| {
        e.blob_id.as_ref().map(BlobId::as_str) == Some("blob_live_01")
    })
    .await
    .unwrap();
    assert_eq!(
        evt.version.as_ref().map(VersionToken::as_str),
        Some("live-etag-1")
    );

    // Release gate and drop cleanly.
    let _ = stalled_release_tx.send(());
}
