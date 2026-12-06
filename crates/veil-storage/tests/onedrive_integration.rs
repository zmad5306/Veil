//! Async integration test suite for [`OneDriveStorageBackend`] against an
//! in-process mocked Microsoft Graph HTTP server (HLR §2, §4; Story #29).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use veil_storage::{
    BLOB_CONTENT_TYPE, BearerToken, BearerTokenProvider, BlobAddress, BlobId, BlobStream,
    BoxFuture, ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT, OneDriveConfig, OneDriveDriveTarget,
    OneDriveStorageBackend, StaticBearerTokenProvider, StorageBackend, StorageError, VersionToken,
    WorkspaceId, WriteCondition,
};

// ============================================================================
// In-Process Mock Microsoft Graph HTTP Server
// ============================================================================

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockBlob {
    item_id: String,
    workspace_id: String,
    name: String,
    bytes: Vec<u8>,
    revision: u64,
    etag: String,
    last_modified: String,
}

#[derive(Debug, Clone)]
struct MockUploadSession {
    workspace_id: String,
    blob_id: String,
    conflict_behavior: String,
    expected_etag: Option<String>,
    buffer: Vec<u8>,
    received_ranges: Vec<String>,
    total_len: Option<usize>,
}

#[derive(Debug, Clone)]
enum DeltaLogEntry {
    Upsert {
        item_id: String,
        name: String,
        size: u64,
        etag: String,
        last_modified: String,
    },
    Delete {
        item_id: String,
        name: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct InjectedFault {
    status: StatusCode,
    retry_after: Option<String>,
    path_contains: Option<String>,
    body_override: Option<String>,
    location: Option<String>,
}

struct MockGraphState {
    base_url: String,
    valid_token: String,
    blobs: BTreeMap<(String, String), MockBlob>,
    sessions: BTreeMap<String, MockUploadSession>,
    cancelled_sessions: Vec<String>,
    delta_logs: BTreeMap<String, Vec<DeltaLogEntry>>,
    delta_tokens: BTreeMap<String, (String, usize)>,
    next_item_num: u64,
    next_session_num: u64,
    next_delta_token_num: u64,
    page_size: usize,
    use_download_url: bool,
    redirect_content_downloads: bool,
    cyclic_children_next_link: bool,
    faults: VecDeque<InjectedFault>,
    requests: Vec<RecordedRequest>,
}

impl MockGraphState {
    fn new(base_url: String, valid_token: String) -> Self {
        Self {
            base_url,
            valid_token,
            blobs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            cancelled_sessions: Vec::new(),
            delta_logs: BTreeMap::new(),
            delta_tokens: BTreeMap::new(),
            next_item_num: 1,
            next_session_num: 1,
            next_delta_token_num: 1,
            page_size: 100,
            use_download_url: false,
            redirect_content_downloads: false,
            cyclic_children_next_link: false,
            faults: VecDeque::new(),
            requests: Vec::new(),
        }
    }

    fn record(&mut self, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) {
        let mut header_map = BTreeMap::new();
        for (name, val) in headers {
            if let Ok(s) = val.to_str() {
                header_map.insert(name.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        self.requests.push(RecordedRequest {
            method: method.as_str().to_owned(),
            path: uri.path().to_owned(),
            query: uri.query().map(str::to_owned),
            headers: header_map,
            body: body.to_vec(),
        });
    }

    fn pop_fault(&mut self, path: &str) -> Option<InjectedFault> {
        let idx = self.faults.iter().position(|f| {
            f.path_contains
                .as_deref()
                .is_none_or(|needle| path.contains(needle))
        })?;
        self.faults.remove(idx)
    }

    fn check_auth(&self, headers: &HeaderMap) -> bool {
        let expected = format!("Bearer {}", self.valid_token);
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == expected)
    }

    fn upsert_blob(&mut self, workspace_id: &str, name: &str, bytes: Vec<u8>) -> MockBlob {
        let key = (workspace_id.to_owned(), name.to_owned());
        let (item_id, rev) = if let Some(existing) = self.blobs.get(&key) {
            (existing.item_id.clone(), existing.revision + 1)
        } else {
            let id = format!("ITEM-{:04}", self.next_item_num);
            self.next_item_num += 1;
            (id, 1)
        };
        let etag = format!("\"{{{item_id}}},{rev}\"");
        let last_modified = format!("2026-12-04T12:00:{:02}Z", (rev % 60));
        let blob = MockBlob {
            item_id: item_id.clone(),
            workspace_id: workspace_id.to_owned(),
            name: name.to_owned(),
            bytes,
            revision: rev,
            etag: etag.clone(),
            last_modified: last_modified.clone(),
        };
        self.blobs.insert(key, blob.clone());
        self.delta_logs
            .entry(workspace_id.to_owned())
            .or_default()
            .push(DeltaLogEntry::Upsert {
                item_id,
                name: name.to_owned(),
                size: blob.bytes.len() as u64,
                etag,
                last_modified,
            });
        blob
    }

    fn delete_blob_entry(
        &mut self,
        workspace_id: &str,
        name: &str,
        omit_name_in_delta: bool,
    ) -> Option<MockBlob> {
        let removed = self
            .blobs
            .remove(&(workspace_id.to_owned(), name.to_owned()))?;
        self.delta_logs
            .entry(workspace_id.to_owned())
            .or_default()
            .push(DeltaLogEntry::Delete {
                item_id: removed.item_id.clone(),
                name: if omit_name_in_delta {
                    None
                } else {
                    Some(removed.name.clone())
                },
            });
        Some(removed)
    }

    /// Removes a blob silently without emitting a delta tombstone (modeling deletion
    /// during a `410 Gone` gap where full resync returns only currently live items).
    fn delete_blob_silently(&mut self, workspace_id: &str, name: &str) {
        let _ = self
            .blobs
            .remove(&(workspace_id.to_owned(), name.to_owned()));
    }

    fn blob_to_json(&self, blob: &MockBlob, include_download_url: bool) -> Value {
        let mut obj = json!({
            "id": blob.item_id,
            "name": blob.name,
            "size": blob.bytes.len(),
            "eTag": blob.etag,
            "cTag": format!("c:{{{}}},{}", blob.item_id, blob.revision),
            "lastModifiedDateTime": blob.last_modified,
            "file": { "mimeType": "application/octet-stream" }
        });
        if include_download_url && self.use_download_url {
            let dl = format!(
                "{}/download/{}/{}?tempauth=preauth-download-secret",
                self.base_url, blob.workspace_id, blob.name
            );
            obj["@microsoft.graph.downloadUrl"] = Value::String(dl);
        }
        obj
    }
}

struct MockGraphServer {
    base_url: String,
    state: Arc<Mutex<MockGraphState>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockGraphServer {
    async fn start(valid_token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}/v1.0");
        let state = Arc::new(Mutex::new(MockGraphState::new(
            base_url.clone(),
            valid_token.to_owned(),
        )));

        let app = Router::new()
            .route(
                "/v1.0/upload-session/{session_id}",
                put(handle_upload_chunk).delete(handle_cancel_session),
            )
            .route(
                "/v1.0/download/{workspace_id}/{blob_id}",
                get(handle_preauth_download),
            )
            .fallback(any(handle_graph_fallback))
            .with_state(Arc::clone(&state));

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url,
            state,
            _task: task,
        }
    }

    fn push_fault(
        &self,
        status: StatusCode,
        retry_after: Option<&str>,
        path_contains: Option<&str>,
    ) {
        let mut guard = self.state.lock().unwrap();
        guard.faults.push_back(InjectedFault {
            status,
            retry_after: retry_after.map(str::to_owned),
            path_contains: path_contains.map(str::to_owned),
            body_override: None,
            location: None,
        });
    }

    fn push_raw_fault(
        &self,
        status: StatusCode,
        body: &str,
        location: Option<&str>,
        path_contains: Option<&str>,
    ) {
        let mut guard = self.state.lock().unwrap();
        guard.faults.push_back(InjectedFault {
            status,
            retry_after: None,
            path_contains: path_contains.map(str::to_owned),
            body_override: Some(body.to_owned()),
            location: location.map(str::to_owned),
        });
    }

    fn set_valid_token(&self, token: &str) {
        token.clone_into(&mut self.state.lock().unwrap().valid_token);
    }

    fn set_page_size(&self, page_size: usize) {
        self.state.lock().unwrap().page_size = page_size.max(1);
    }

    fn set_use_download_url(&self, enabled: bool) {
        self.state.lock().unwrap().use_download_url = enabled;
    }

    fn set_redirect_content_downloads(&self, enabled: bool) {
        self.state.lock().unwrap().redirect_content_downloads = enabled;
    }

    fn set_cyclic_children_next_link(&self, enabled: bool) {
        self.state.lock().unwrap().cyclic_children_next_link = enabled;
    }

    fn inject_remote_blob(&self, ws: &str, name: &str, bytes: &[u8]) -> MockBlob {
        self.state
            .lock()
            .unwrap()
            .upsert_blob(ws, name, bytes.to_vec())
    }

    fn inject_remote_delete(&self, ws: &str, name: &str, omit_name_in_delta: bool) {
        let _ = self
            .state
            .lock()
            .unwrap()
            .delete_blob_entry(ws, name, omit_name_in_delta);
    }

    fn delete_blob_silently(&self, ws: &str, name: &str) {
        self.state.lock().unwrap().delete_blob_silently(ws, name);
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    fn cancelled_sessions(&self) -> Vec<String> {
        self.state.lock().unwrap().cancelled_sessions.clone()
    }
}

fn fault_response(fault: &InjectedFault) -> Response {
    let mut resp = if let Some(ref body) = fault.body_override {
        (fault.status, body.clone()).into_response()
    } else {
        (
            fault.status,
            Json(json!({ "error": { "code": "injectedFault" } })),
        )
            .into_response()
    };
    if let Some(ref ra) = fault.retry_after
        && let Ok(val) = HeaderValue::from_str(ra)
    {
        resp.headers_mut().insert("retry-after", val);
    }
    if let Some(ref loc) = fault.location
        && let Ok(val) = HeaderValue::from_str(loc)
    {
        resp.headers_mut().insert("location", val);
    }
    resp
}

async fn handle_preauth_download(
    State(state): State<Arc<Mutex<MockGraphState>>>,
    Path((workspace_id, blob_id)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut guard = state.lock().unwrap();
    guard.record(&method, &uri, &headers, &[]);

    // Per Microsoft Graph spec, pre-authenticated download URLs must NOT receive Authorization.
    if headers.contains_key("authorization") {
        return (
            StatusCode::BAD_REQUEST,
            "Authorization header must not be sent to pre-authenticated downloadUrl",
        )
            .into_response();
    }

    if let Some(fault) = guard.pop_fault(uri.path()) {
        return fault_response(&fault);
    }

    match guard.blobs.get(&(workspace_id, blob_id)) {
        Some(blob) => {
            let mut resp = (StatusCode::OK, blob.bytes.clone()).into_response();
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static(BLOB_CONTENT_TYPE));
            if let Ok(etag_val) = HeaderValue::from_str(&blob.etag) {
                resp.headers_mut().insert("etag", etag_val);
            }
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_cancel_session(
    State(state): State<Arc<Mutex<MockGraphState>>>,
    Path(session_id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let mut guard = state.lock().unwrap();
    guard.record(&method, &uri, &headers, &[]);
    guard.sessions.remove(&session_id);
    guard.cancelled_sessions.push(session_id);
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_upload_chunk(
    State(state): State<Arc<Mutex<MockGraphState>>>,
    Path(session_id): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut guard = state.lock().unwrap();
    guard.record(&method, &uri, &headers, &body);

    // Pre-authenticated uploadUrl must NOT receive Authorization header.
    if headers.contains_key("authorization") {
        return (
            StatusCode::BAD_REQUEST,
            "Authorization header must not be sent to uploadUrl",
        )
            .into_response();
    }

    if let Some(fault) = guard.pop_fault(uri.path()) {
        return fault_response(&fault);
    }

    let Some(range_hdr) = headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return (StatusCode::BAD_REQUEST, "missing Content-Range").into_response();
    };

    let Some((start, end, total)) = parse_content_range(&range_hdr) else {
        return (StatusCode::BAD_REQUEST, "malformed Content-Range").into_response();
    };
    if end - start + 1 != body.len() {
        return (StatusCode::BAD_REQUEST, "Content-Range length mismatch").into_response();
    }
    // Enforce Microsoft Graph 320 KiB alignment on non-final fragments.
    if end + 1 < total && body.len() % ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT != 0 {
        return (
            StatusCode::BAD_REQUEST,
            "non-final upload chunk must be a multiple of 320 KiB",
        )
            .into_response();
    }

    let Some(session) = guard.sessions.get_mut(&session_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    if session.buffer.len() != start {
        return (StatusCode::RANGE_NOT_SATISFIABLE, "non-contiguous range").into_response();
    }
    session.buffer.extend_from_slice(&body);
    session.received_ranges.push(range_hdr);
    session.total_len = Some(total);

    if end + 1 < total {
        return (
            StatusCode::ACCEPTED,
            Json(json!({
                "nextExpectedRanges": [format!("{}-", end + 1)]
            })),
        )
            .into_response();
    }

    // Final chunk: enforce conflict behavior and If-Match atomically before committing.
    let finished = guard.sessions.remove(&session_id).unwrap();
    let key = (finished.workspace_id.clone(), finished.blob_id.clone());
    let existing = guard.blobs.get(&key);

    let effective_if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or(finished.expected_etag);

    if finished.conflict_behavior == "fail" && existing.is_some() {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": { "code": "nameAlreadyExists" } })),
        )
            .into_response();
    }
    if let Some(expected) = effective_if_match {
        match existing {
            Some(cur) if cur.etag == expected => {}
            _ => {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    Json(json!({ "error": { "code": "itemNotFoundOrEtagMismatch" } })),
                )
                    .into_response();
            }
        }
    }

    let blob = guard.upsert_blob(&finished.workspace_id, &finished.blob_id, finished.buffer);
    let item_json = guard.blob_to_json(&blob, false);
    let mut resp = (StatusCode::CREATED, Json(item_json)).into_response();
    if let Ok(val) = HeaderValue::from_str(&blob.etag) {
        resp.headers_mut().insert("etag", val);
    }
    resp
}

fn parse_content_range(header: &str) -> Option<(usize, usize, usize)> {
    let rest = header.strip_prefix("bytes ")?;
    let (range_part, total_str) = rest.split_once('/')?;
    let (start_str, end_str) = range_part.split_once('-')?;
    let start: usize = start_str.parse().ok()?;
    let end: usize = end_str.parse().ok()?;
    let total: usize = total_str.parse().ok()?;
    if start <= end && end < total {
        Some((start, end, total))
    } else {
        None
    }
}

async fn handle_graph_fallback(
    State(state): State<Arc<Mutex<MockGraphState>>>,
    Query(query): Query<BTreeMap<String, String>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut guard = state.lock().unwrap();
    guard.record(&method, &uri, &headers, &body);

    if !guard.check_auth(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": "InvalidAuthenticationToken" } })),
        )
            .into_response();
    }

    if let Some(fault) = guard.pop_fault(uri.path()) {
        return fault_response(&fault);
    }

    let path = uri.path();
    let Some((_, after_colon)) = path.split_once(":/") else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let (item_path, action) = match after_colon.split_once(":/") {
        Some((p, act)) => (p, Some(act)),
        None => (after_colon, None),
    };

    let segments: Vec<&str> = item_path.split('/').filter(|s| !s.is_empty()).collect();

    match (method, action, segments.as_slice()) {
        // Workspace listing: GET .../root:/Veil/<ws>:/children
        (Method::GET, Some("children"), ["Veil", ws]) => handle_list_children(&guard, ws, &query),
        // Workspace delta: GET .../root:/Veil/<ws>:/delta
        (Method::GET, Some("delta"), ["Veil", ws]) => handle_delta(&mut guard, ws, &query),
        // Blob metadata: GET .../root:/Veil/<ws>/<blob>
        (Method::GET, None, ["Veil", ws, blob_id]) => {
            match guard.blobs.get(&((*ws).to_owned(), (*blob_id).to_owned())) {
                Some(blob) => {
                    let body_json = guard.blob_to_json(blob, true);
                    (StatusCode::OK, Json(body_json)).into_response()
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        // Blob content download: GET .../root:/Veil/<ws>/<blob>:/content
        (Method::GET, Some("content"), ["Veil", ws, blob_id]) => {
            match guard.blobs.get(&((*ws).to_owned(), (*blob_id).to_owned())) {
                Some(blob) => {
                    if guard.redirect_content_downloads {
                        let dl = format!(
                            "{}/download/{}/{}?tempauth=redirect-download-secret",
                            guard.base_url, blob.workspace_id, blob.name
                        );
                        let mut resp = StatusCode::FOUND.into_response();
                        resp.headers_mut()
                            .insert("location", HeaderValue::from_str(&dl).unwrap());
                        return resp;
                    }
                    let mut resp = (StatusCode::OK, blob.bytes.clone()).into_response();
                    resp.headers_mut()
                        .insert("content-type", HeaderValue::from_static(BLOB_CONTENT_TYPE));
                    if let Ok(val) = HeaderValue::from_str(&blob.etag) {
                        resp.headers_mut().insert("etag", val);
                    }
                    resp
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        // Simple PUT upload: PUT .../root:/Veil/<ws>/<blob>:/content
        (Method::PUT, Some("content"), ["Veil", ws, blob_id]) => {
            let key = ((*ws).to_owned(), (*blob_id).to_owned());
            let existing = guard.blobs.get(&key);

            let conflict_fail = query
                .get("@microsoft.graph.conflictBehavior")
                .is_some_and(|v| v == "fail")
                || headers
                    .get("if-none-match")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == "*");

            if conflict_fail && existing.is_some() {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": { "code": "nameAlreadyExists" } })),
                )
                    .into_response();
            }

            if let Some(if_match) = headers.get("if-match").and_then(|v| v.to_str().ok()) {
                match existing {
                    Some(cur) if cur.etag == if_match => {}
                    _ => {
                        return (
                            StatusCode::PRECONDITION_FAILED,
                            Json(json!({ "error": { "code": "etagMismatch" } })),
                        )
                            .into_response();
                    }
                }
            }

            let blob = guard.upsert_blob(ws, blob_id, body.to_vec());
            let body_json = guard.blob_to_json(&blob, false);
            let mut resp = (StatusCode::OK, Json(body_json)).into_response();
            if let Ok(val) = HeaderValue::from_str(&blob.etag) {
                resp.headers_mut().insert("etag", val);
            }
            resp
        }
        // Create upload session: POST .../root:/Veil/<ws>/<blob>:/createUploadSession
        (Method::POST, Some("createUploadSession"), ["Veil", ws, blob_id]) => {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            let conflict_behavior = parsed
                .pointer("/item/@microsoft.graph.conflictBehavior")
                .and_then(Value::as_str)
                .unwrap_or("replace")
                .to_owned();

            let key = ((*ws).to_owned(), (*blob_id).to_owned());
            let existing = guard.blobs.get(&key);

            let if_none_match = headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v == "*");
            if (conflict_behavior == "fail" || if_none_match) && existing.is_some() {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": { "code": "nameAlreadyExists" } })),
                )
                    .into_response();
            }

            let expected_etag = headers
                .get("if-match")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(ref etag) = expected_etag {
                match existing {
                    Some(cur) if &cur.etag == etag => {}
                    _ => {
                        return (
                            StatusCode::PRECONDITION_FAILED,
                            Json(json!({ "error": { "code": "etagMismatch" } })),
                        )
                            .into_response();
                    }
                }
            }

            let session_id = format!("sess_{}", guard.next_session_num);
            guard.next_session_num += 1;
            let upload_url = format!(
                "{}/upload-session/{session_id}?tempauth=session-upload-secret",
                guard.base_url
            );
            guard.sessions.insert(
                session_id,
                MockUploadSession {
                    workspace_id: (*ws).to_owned(),
                    blob_id: (*blob_id).to_owned(),
                    conflict_behavior,
                    expected_etag,
                    buffer: Vec::new(),
                    received_ranges: Vec::new(),
                    total_len: None,
                },
            );
            (
                StatusCode::OK,
                Json(json!({
                    "uploadUrl": upload_url,
                    "expirationDateTime": "2026-12-05T00:00:00Z"
                })),
            )
                .into_response()
        }
        // Delete blob: DELETE .../root:/Veil/<ws>/<blob>
        (Method::DELETE, None, ["Veil", ws, blob_id]) => {
            let key = ((*ws).to_owned(), (*blob_id).to_owned());
            let Some(existing) = guard.blobs.get(&key) else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if let Some(if_match) = headers.get("if-match").and_then(|v| v.to_str().ok())
                && existing.etag != if_match
            {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    Json(json!({ "error": { "code": "etagMismatch" } })),
                )
                    .into_response();
            }
            let _ = guard.delete_blob_entry(ws, blob_id, false);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn handle_list_children(
    guard: &MockGraphState,
    ws: &str,
    query: &BTreeMap<String, String>,
) -> Response {
    if guard.cyclic_children_next_link {
        let cyclic_link = format!(
            "{}/me/drive/root:/Veil/{ws}:/children?$skiptoken=loop",
            guard.base_url
        );
        return (
            StatusCode::OK,
            Json(json!({
                "value": [],
                "@odata.nextLink": cyclic_link
            })),
        )
            .into_response();
    }

    let mut items: Vec<Value> = guard
        .blobs
        .iter()
        .filter(|((w, _), _)| w == ws)
        .map(|(_, blob)| guard.blob_to_json(blob, false))
        .collect();

    if items.is_empty() && !guard.delta_logs.contains_key(ws) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Add a non-file folder item to verify `list_blobs` ignores folders.
    if query.get("$skiptoken").is_none() {
        items.push(json!({
            "id": "FOLDER-0001",
            "name": "subfolder_ignored",
            "folder": { "childCount": 0 }
        }));
    }

    let offset: usize = query
        .get("$skiptoken")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let end = (offset + guard.page_size).min(items.len());
    let page_slice = if offset < items.len() {
        items[offset..end].to_vec()
    } else {
        Vec::new()
    };

    let mut resp = json!({ "value": page_slice });
    if end < items.len() {
        resp["@odata.nextLink"] = Value::String(format!(
            "{}/me/drive/root:/Veil/{ws}:/children?$skiptoken={end}",
            guard.base_url
        ));
    }
    (StatusCode::OK, Json(resp)).into_response()
}

fn handle_delta(
    guard: &mut MockGraphState,
    ws: &str,
    query: &BTreeMap<String, String>,
) -> Response {
    // Full snapshot query (no `token` and no `$skiptoken` after a resync): return currently
    // existing live blobs (matching real Microsoft Graph full `/delta` semantics where
    // previously deleted items do NOT appear as tombstones in a fresh snapshot).
    if let Some(tok) = query.get("token") {
        let Some((tok_ws, start_offset)) = guard.delta_tokens.get(tok).cloned() else {
            return (
                StatusCode::GONE,
                Json(json!({ "error": { "code": "resyncRequired" } })),
            )
                .into_response();
        };
        if tok_ws != ws {
            return StatusCode::GONE.into_response();
        }
        return build_incremental_delta_page(guard, ws, start_offset);
    }

    // Initial or full-resync snapshot: emit currently live blobs paginated by `$skiptoken`.
    let live_items: Vec<Value> = guard
        .blobs
        .iter()
        .filter(|((w, _), _)| w == ws)
        .map(|(_, blob)| guard.blob_to_json(blob, false))
        .collect();
    let offset: usize = query
        .get("$skiptoken")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let end = (offset + guard.page_size).min(live_items.len());
    let slice = if offset < live_items.len() {
        live_items[offset..end].to_vec()
    } else {
        Vec::new()
    };

    let mut resp = json!({ "value": slice });
    if end < live_items.len() {
        resp["@odata.nextLink"] = Value::String(format!(
            "{}/me/drive/root:/Veil/{ws}:/delta?$skiptoken={end}",
            guard.base_url
        ));
    } else {
        let log_len = guard.delta_logs.get(ws).map_or(0, Vec::len);
        let token_id = format!("dtok_{}", guard.next_delta_token_num);
        guard.next_delta_token_num += 1;
        guard
            .delta_tokens
            .insert(token_id.clone(), (ws.to_owned(), log_len));
        resp["@odata.deltaLink"] = Value::String(format!(
            "{}/me/drive/root:/Veil/{ws}:/delta?token={token_id}",
            guard.base_url
        ));
    }
    (StatusCode::OK, Json(resp)).into_response()
}

fn build_incremental_delta_page(
    guard: &mut MockGraphState,
    ws: &str,
    start_offset: usize,
) -> Response {
    let log_len = guard.delta_logs.get(ws).map_or(0, Vec::len);
    let entries: Vec<Value> = guard
        .delta_logs
        .get(ws)
        .map(|log| {
            if start_offset < log.len() {
                log[start_offset..]
                    .iter()
                    .map(|entry| match entry {
                        DeltaLogEntry::Upsert {
                            item_id,
                            name,
                            size,
                            etag,
                            last_modified,
                        } => json!({
                            "id": item_id,
                            "name": name,
                            "size": size,
                            "eTag": etag,
                            "lastModifiedDateTime": last_modified,
                            "file": { "mimeType": "application/octet-stream" }
                        }),
                        DeltaLogEntry::Delete { item_id, name } => {
                            let mut obj = json!({
                                "id": item_id,
                                "deleted": { "state": "deleted" }
                            });
                            if let Some(n) = name {
                                obj["name"] = Value::String(n.clone());
                            }
                            obj
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default();

    let token_id = format!("dtok_{}", guard.next_delta_token_num);
    guard.next_delta_token_num += 1;
    guard
        .delta_tokens
        .insert(token_id.clone(), (ws.to_owned(), log_len));

    (
        StatusCode::OK,
        Json(json!({
            "value": entries,
            "@odata.deltaLink": format!("{}/me/drive/root:/Veil/{ws}:/delta?token={token_id}", guard.base_url)
        })),
    )
        .into_response()
}

// ============================================================================
// Test Token Provider Supporting Scripted Refresh
// ============================================================================

struct RefreshingTestTokenProvider {
    current: Mutex<BearerToken>,
    refreshed: BearerToken,
    refresh_calls: AtomicUsize,
}

impl RefreshingTestTokenProvider {
    fn new(initial: &str, refreshed: &str) -> Self {
        Self {
            current: Mutex::new(BearerToken::new(initial).unwrap()),
            refreshed: BearerToken::new(refreshed).unwrap(),
            refresh_calls: AtomicUsize::new(0),
        }
    }

    fn refresh_count(&self) -> usize {
        self.refresh_calls.load(Ordering::SeqCst)
    }
}

impl BearerTokenProvider for RefreshingTestTokenProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        let tok = self.current.lock().unwrap().clone();
        Box::pin(async move { Ok(tok) })
    }

    fn refresh_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        let new_tok = self.refreshed.clone();
        *self.current.lock().unwrap() = new_tok.clone();
        Box::pin(async move { Ok(new_tok) })
    }
}

fn mock_config(server: &MockGraphServer, auto_poll_delta: bool) -> OneDriveConfig {
    OneDriveConfig::new()
        .with_graph_base_url(&server.base_url)
        .with_allow_insecure_http(true)
        .with_drive_target(OneDriveDriveTarget::Me)
        .with_root_path("/Veil")
        .with_auto_poll_delta(auto_poll_delta)
        .with_delta_poll_interval(Duration::from_millis(20))
        .with_backoff(Duration::from_millis(10), Duration::from_millis(80))
}

fn build_backend(
    server: &MockGraphServer,
    token: &str,
    auto_poll_delta: bool,
) -> OneDriveStorageBackend {
    let provider = Arc::new(StaticBearerTokenProvider::new(
        BearerToken::new(token).unwrap(),
    ));
    OneDriveStorageBackend::new(mock_config(server, auto_poll_delta), provider).unwrap()
}

// ============================================================================
// Integration Tests
// ============================================================================

#[tokio::test]
async fn onedrive_enforces_mounted_workspace_isolation_and_zero_network_for_unmounted() {
    let server = MockGraphServer::start("tok_valid_isolation").await;
    let backend = build_backend(&server, "tok_valid_isolation", false);

    let ws_a = WorkspaceId::new("ws_alpha_001").unwrap();
    let ws_b = WorkspaceId::new("ws_beta_002").unwrap();
    let addr_a = BlobAddress::new(ws_a.clone(), BlobId::new("blob_a1").unwrap());
    let addr_b = BlobAddress::new(ws_b.clone(), BlobId::new("blob_b1").unwrap());

    assert!(
        backend
            .get_blob(&addr_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .head_blob(&addr_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .put_blob_atomic(
                &addr_a,
                BlobStream::from_bytes(b"cipher".to_vec()),
                WriteCondition::Any
            )
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .delete_blob(&addr_a, None)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .list_blobs(&ws_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .watch_sync_state(&ws_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        backend
            .poll_workspace_delta(&ws_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );
    assert!(
        server.recorded_requests().is_empty(),
        "unmounted workspace calls must never touch the network"
    );

    backend.mount_workspace(&ws_a).await.unwrap();
    backend.mount_workspace(&ws_a).await.unwrap();
    backend.mount_workspace(&ws_b).await.unwrap();
    assert_eq!(
        backend.mounted_workspaces().await.unwrap(),
        vec![ws_a.clone(), ws_b.clone()]
    );
    assert!(backend.is_workspace_mounted(&ws_a).await.unwrap());

    let mut watcher_a = backend.watch_sync_state(&ws_a).await.unwrap();

    backend
        .put_blob_atomic(
            &addr_a,
            BlobStream::from_bytes(b"alpha-cipher".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    backend
        .put_blob_atomic(
            &addr_b,
            BlobStream::from_bytes(b"beta-cipher".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    let list_a = backend.list_blobs(&ws_a).await.unwrap();
    let list_b = backend.list_blobs(&ws_b).await.unwrap();
    assert_eq!(list_a.len(), 1);
    assert_eq!(list_a[0].id, addr_a.blob_id);
    assert_eq!(list_b.len(), 1);
    assert_eq!(list_b[0].id, addr_b.blob_id);

    assert!(
        watcher_a
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_syncing()
    );
    assert!(
        watcher_a
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_synced()
    );

    backend.unmount_workspace(&ws_a).await.unwrap();
    assert!(!backend.is_workspace_mounted(&ws_a).await.unwrap());
    assert!(
        watcher_a.next_event().await.is_none(),
        "unmount must close watcher cleanly"
    );
    assert!(
        backend
            .get_blob(&addr_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );

    let (bytes_b, _) = backend
        .get_blob(&addr_b)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(bytes_b, b"beta-cipher");

    backend.mount_workspace(&ws_a).await.unwrap();
    let (bytes_a, _) = backend
        .get_blob(&addr_a)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(bytes_a, b"alpha-cipher");
}

#[tokio::test]
async fn onedrive_simple_upload_get_head_list_pagination_and_delete() {
    let server = MockGraphServer::start("tok_simple_ops").await;
    server.set_page_size(2);
    server.set_use_download_url(true);
    let backend = build_backend(&server, "tok_simple_ops", false);

    let ws = WorkspaceId::new("ws_simple_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    assert_eq!(backend.list_blobs(&ws).await.unwrap(), Vec::new());

    let payloads: Vec<(&str, Vec<u8>)> = vec![
        ("blob_05", b"fifth-ciphertext".to_vec()),
        ("blob_01", b"".to_vec()),
        ("blob_03", b"third-ciphertext-payload".to_vec()),
        ("blob_02", b"second-ciphertext".to_vec()),
        ("blob_04", b"fourth-ciphertext".to_vec()),
    ];

    let mut versions = BTreeMap::new();
    for (name, bytes) in &payloads {
        let addr = BlobAddress::new(ws.clone(), BlobId::new(*name).unwrap());
        let meta = backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(bytes.clone()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();
        assert_eq!(meta.size_bytes, bytes.len() as u64);
        assert_eq!(meta.content_type(), BLOB_CONTENT_TYPE);
        versions.insert((*name).to_owned(), meta.version);
    }

    let listed = backend.list_blobs(&ws).await.unwrap();
    let listed_ids: Vec<&str> = listed.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        listed_ids,
        vec!["blob_01", "blob_02", "blob_03", "blob_04", "blob_05"]
    );

    let addr3 = BlobAddress::new(ws.clone(), BlobId::new("blob_03").unwrap());
    let head3 = backend.head_blob(&addr3).await.unwrap().unwrap();
    assert_eq!(head3.version, versions["blob_03"]);
    assert_eq!(head3.size_bytes, 24);

    let (fetched3, meta3) = backend
        .get_blob(&addr3)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(fetched3, b"third-ciphertext-payload");
    assert_eq!(meta3.version, versions["blob_03"]);

    // Direct `:/content` download path when `@microsoft.graph.downloadUrl` is omitted.
    server.set_use_download_url(false);
    let addr1 = BlobAddress::new(ws.clone(), BlobId::new("blob_01").unwrap());
    let (fetched1, _) = backend
        .get_blob(&addr1)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(fetched1, b"");

    backend
        .delete_blob(&addr3, Some(&versions["blob_03"]))
        .await
        .unwrap();
    assert!(backend.head_blob(&addr3).await.unwrap().is_none());
    assert!(backend.get_blob(&addr3).await.unwrap_err().is_not_found());
    assert!(
        backend
            .delete_blob(&addr3, None)
            .await
            .unwrap_err()
            .is_not_found()
    );
}

#[tokio::test]
async fn onedrive_chunked_upload_session_spills_to_disk_and_aborts_atomically() {
    let server = MockGraphServer::start("tok_chunked").await;
    let config = mock_config(&server, false)
        .with_simple_upload_limit(64)
        .with_upload_chunk_size(ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT)
        .with_max_rate_limit_retries(0);
    let backend = OneDriveStorageBackend::new(
        config,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_chunked").unwrap(),
        )),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_chunked_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_large_01").unwrap());
    backend.mount_workspace(&ws).await.unwrap();

    // 700 KiB opaque payload (exceeds 64-byte simple limit) -> 3 Graph-aligned 320 KiB fragments:
    // bytes 0-327679/716800, bytes 327680-655359/716800, bytes 655360-716799/716800.
    let total_size: usize = 700 * 1024;
    let large_payload: Vec<u8> = (0..total_size)
        .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
        .collect();
    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes_chunked(&large_payload, 65_536),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, total_size as u64);

    let (downloaded, dl_meta) = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(downloaded, large_payload);
    assert_eq!(dl_meta.version, meta.version);

    let reqs = server.recorded_requests();
    assert!(reqs.iter().any(|r| {
        r.method == "POST"
            && r.path
                .ends_with("/Veil/ws_chunked_01/blob_large_01:/createUploadSession")
    }));
    let chunk_puts: Vec<&RecordedRequest> = reqs
        .iter()
        .filter(|r| r.method == "PUT" && r.path.starts_with("/v1.0/upload-session/"))
        .collect();
    assert_eq!(chunk_puts.len(), 3);
    let ranges: Vec<&str> = chunk_puts
        .iter()
        .map(|r| r.headers["content-range"].as_str())
        .collect();
    assert_eq!(
        ranges,
        vec![
            "bytes 0-327679/716800",
            "bytes 327680-655359/716800",
            "bytes 655360-716799/716800"
        ]
    );
    for put_req in &chunk_puts {
        assert!(!put_req.headers.contains_key("authorization"));
        assert_eq!(put_req.headers["content-type"], BLOB_CONTENT_TYPE);
    }

    // Mid-stream read error aborts BEFORE creating any upload session; existing blob stays intact.
    let req_count_before = server.recorded_requests().len();
    let failing_stream = BlobStream::from_fallible_chunks([
        Ok(vec![0xAA; 128]),
        Err(StorageError::StreamError("simulated pipe break".to_owned())),
    ]);
    let stream_err = backend
        .put_blob_atomic(&addr, failing_stream, WriteCondition::Any)
        .await
        .unwrap_err();
    assert!(matches!(stream_err, StorageError::StreamError(_)));
    assert_eq!(
        server.recorded_requests().len(),
        req_count_before,
        "mid-stream failure must not initiate an upload session"
    );

    // Server error during chunk upload cancels the upload session via DELETE and preserves blob.
    server.push_fault(
        StatusCode::INTERNAL_SERVER_ERROR,
        None,
        Some("/upload-session/"),
    );
    let replacement = vec![0xBB; ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT + 128];
    let err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(replacement),
            WriteCondition::IfMatch(meta.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(
        server.cancelled_sessions().len(),
        1,
        "failed upload session must be explicitly cancelled via DELETE"
    );

    let (still_original, _) = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(still_original, large_payload);
}

#[tokio::test]
async fn onedrive_optimistic_concurrency_if_match_and_if_none_match_conflicts() {
    let server = MockGraphServer::start("tok_conflicts").await;
    let config = mock_config(&server, false)
        .with_simple_upload_limit(32)
        .with_upload_chunk_size(ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT);
    let backend = OneDriveStorageBackend::new(
        config,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_conflicts").unwrap(),
        )),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_cas_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_cas_01").unwrap());
    backend.mount_workspace(&ws).await.unwrap();
    let mut events = backend.watch_sync_state(&ws).await.unwrap();

    // 1. Simple PUT with IfNotExists succeeds on create, conflicts on duplicate.
    let m1 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let _ = events.next_event().await; // Syncing
    let _ = events.next_event().await; // Synced(v1)

    let dup_err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"dup".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        dup_err,
        StorageError::Conflict {
            expected: None,
            actual: Some(ref actual),
            ..
        } if actual == m1.version.as_str()
    ));
    let conflict_evt = events.next_event().await.unwrap().unwrap();
    assert!(conflict_evt.state.is_conflict());
    assert_eq!(conflict_evt.blob_id, Some(addr.blob_id.clone()));

    // 2. Simple PUT with stale IfMatch conflicts; matching IfMatch succeeds.
    let stale = VersionToken::new("\"stale-etag\"").unwrap();
    let stale_err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"bad".to_vec()),
            WriteCondition::IfMatch(stale),
        )
        .await
        .unwrap_err();
    assert!(stale_err.is_conflict());
    assert!(
        events
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_conflict()
    );

    let m2 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-updated".to_vec()),
            WriteCondition::IfMatch(m1.version.clone()),
        )
        .await
        .unwrap();
    assert_ne!(m2.version, m1.version);
    let _ = events.next_event().await; // Syncing
    let _ = events.next_event().await; // Synced(v2)

    // 3. Large upload session: IfNotExists conflicts; stale IfMatch fails fast in preflight
    //    WITHOUT calling createUploadSession!
    let large_v3 = vec![0xCC; 128];
    let sess_dup = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(large_v3.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(sess_dup.is_conflict());
    assert!(
        events
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_conflict()
    );

    let session_posts_before = server
        .recorded_requests()
        .iter()
        .filter(|r| r.path.ends_with(":/createUploadSession"))
        .count();
    let sess_stale = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(large_v3.clone()),
            WriteCondition::IfMatch(m1.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(sess_stale.is_conflict());
    assert!(
        events
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_conflict()
    );
    let session_posts_after = server
        .recorded_requests()
        .iter()
        .filter(|r| r.path.ends_with(":/createUploadSession"))
        .count();
    assert_eq!(
        session_posts_after, session_posts_before,
        "stale IfMatch on large upload must fail fast in preflight without creating an upload session"
    );

    let m3 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(large_v3),
            WriteCondition::IfMatch(m2.version.clone()),
        )
        .await
        .unwrap();
    assert_ne!(m3.version, m2.version);
    let _ = events.next_event().await; // Syncing
    let _ = events.next_event().await; // Synced(v3)

    // 4. delete_blob with stale ETag conflicts; current ETag succeeds.
    let del_conflict = backend
        .delete_blob(&addr, Some(&m2.version))
        .await
        .unwrap_err();
    assert!(del_conflict.is_conflict());
    assert!(
        events
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_conflict()
    );

    backend.delete_blob(&addr, Some(&m3.version)).await.unwrap();
    assert!(
        events
            .next_event()
            .await
            .unwrap()
            .unwrap()
            .state
            .is_syncing()
    );
    let final_del = events.next_event().await.unwrap().unwrap();
    assert!(final_del.state.is_synced());
    assert!(final_del.version.is_none());
}

#[tokio::test]
async fn onedrive_401_automatic_single_refresh_retry_and_token_redaction() {
    let expired_secret = "expired_oauth_secret_DO_NOT_LOG_98765";
    let fresh_secret = "fresh_oauth_secret_DO_NOT_LOG_12345";

    let server = MockGraphServer::start(fresh_secret).await;
    let provider = Arc::new(RefreshingTestTokenProvider::new(
        expired_secret,
        fresh_secret,
    ));
    let backend = OneDriveStorageBackend::new(
        mock_config(&server, false),
        Arc::clone(&provider) as Arc<dyn BearerTokenProvider>,
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_auth_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_auth_01").unwrap());
    backend.mount_workspace(&ws).await.unwrap();

    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"auth-ok".to_vec()),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, 7);
    assert_eq!(provider.refresh_count(), 1);

    server.set_valid_token("completely_different_server_token");
    let err = backend.head_blob(&addr).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(
        provider.refresh_count(),
        2,
        "401 handler must refresh at most once per request"
    );

    let err_str = err.to_string();
    let debug_str = format!("{backend:?}");
    for secret in [expired_secret, fresh_secret] {
        assert!(!err_str.contains(secret));
        assert!(!debug_str.contains(secret));
    }
    assert!(debug_str.contains("[REDACTED]"));
}

#[tokio::test]
async fn onedrive_429_retry_after_and_503_offline_recovery() {
    let server = MockGraphServer::start("tok_throttle").await;
    let config = mock_config(&server, false)
        .with_max_rate_limit_retries(2)
        .with_backoff(Duration::from_millis(10), Duration::from_millis(40));
    let backend = OneDriveStorageBackend::new(
        config,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_throttle").unwrap(),
        )),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_throttle_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_throttle_01").unwrap());
    backend.mount_workspace(&ws).await.unwrap();

    server.push_fault(StatusCode::TOO_MANY_REQUESTS, Some("0"), Some(":/content"));
    server.push_fault(StatusCode::TOO_MANY_REQUESTS, Some("1"), Some(":/content"));

    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"survived-throttling".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, 19);

    let put_attempts = server
        .recorded_requests()
        .iter()
        .filter(|r| r.method == "PUT" && r.path.ends_with(":/content"))
        .count();
    assert_eq!(put_attempts, 3);

    let mut watcher = backend.watch_sync_state(&ws).await.unwrap();
    for _ in 0..3 {
        server.push_fault(StatusCode::SERVICE_UNAVAILABLE, Some("0"), Some(":/delta"));
    }
    let delta_err = backend.poll_workspace_delta(&ws).await.unwrap_err();
    assert!(matches!(delta_err, StorageError::Offline(_)));
    assert!(delta_err.is_retryable());

    let offline_evt = watcher.next_event().await.unwrap().unwrap();
    assert!(offline_evt.blob_id.is_none());
    assert!(offline_evt.state.is_offline());

    let recovered = backend.poll_workspace_delta(&ws).await.unwrap();
    assert!(
        recovered
            .iter()
            .any(|e| e.blob_id.is_none() && e.state.is_synced())
    );
    let synced_evt = watcher.next_event().await.unwrap().unwrap();
    assert!(synced_evt.blob_id.is_none());
    assert!(synced_evt.state.is_synced());
}

#[tokio::test]
async fn onedrive_delta_sync_observation_conflicts_nameless_deletions_and_410_resync_pruning() {
    let server = MockGraphServer::start("tok_delta").await;
    server.set_page_size(2);
    let backend = build_backend(&server, "tok_delta", false);

    let ws = WorkspaceId::new("ws_delta_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let mut stream = backend.watch_sync_state(&ws).await.unwrap();

    // Seed 3 remote blobs (spans multiple pages via @odata.nextLink -> @odata.deltaLink).
    server.inject_remote_blob("ws_delta_01", "blob_d1", b"one");
    server.inject_remote_blob("ws_delta_01", "blob_d2", b"two");
    server.inject_remote_blob("ws_delta_01", "blob_d3", b"three");

    let initial_events = backend.poll_workspace_delta(&ws).await.unwrap();
    assert_eq!(initial_events.len(), 3);
    assert!(backend.has_delta_cursor(&ws).unwrap());
    for _ in 0..3 {
        let evt = stream.next_event().await.unwrap().unwrap();
        assert!(evt.state.is_synced());
        assert!(evt.version.is_some());
    }

    assert_eq!(backend.poll_workspace_delta(&ws).await.unwrap(), Vec::new());

    // Inject remote conflict artifacts: opaque `_conflict-` copy and OneDrive rename ` (1)`.
    server.inject_remote_blob("ws_delta_01", "blob_d1_conflict-20261204", b"branch-a");
    server.inject_remote_blob("ws_delta_01", "blob_d2 (1)", b"branch-b");

    let conflict_events = backend.poll_workspace_delta(&ws).await.unwrap();
    assert_eq!(conflict_events.len(), 2);

    let c1 = stream.next_event().await.unwrap().unwrap();
    assert_eq!(c1.blob_id, Some(BlobId::new("blob_d1").unwrap()));
    assert!(c1.state.is_conflict());
    assert_eq!(
        c1.conflict
            .as_ref()
            .and_then(|d| d.conflicting_blob_id.as_ref()),
        Some(&BlobId::new("blob_d1_conflict-20261204").unwrap())
    );

    let c2 = stream.next_event().await.unwrap().unwrap();
    assert_eq!(c2.blob_id, Some(BlobId::new("blob_d2").unwrap()));
    assert!(c2.state.is_conflict());
    assert!(c2.conflict.as_ref().unwrap().conflicting_blob_id.is_none());

    // Nameless deletion of the non-opaque conflict copy (`blob_d2 (1)`) resolves `blob_d2`
    // back to SyncState::Synced via Graph item.id indexing!
    server.inject_remote_delete("ws_delta_01", "blob_d2 (1)", true);
    let resolved_events = backend.poll_workspace_delta(&ws).await.unwrap();
    assert_eq!(resolved_events.len(), 1);
    let resolved_evt = stream.next_event().await.unwrap().unwrap();
    assert_eq!(resolved_evt.blob_id, Some(BlobId::new("blob_d2").unwrap()));
    assert!(resolved_evt.state.is_synced());
    assert!(resolved_evt.version.is_some());

    // Nameless deletion of regular blob `blob_d3` resolves via item_id_index.
    server.inject_remote_delete("ws_delta_01", "blob_d3", true);
    let del_events = backend.poll_workspace_delta(&ws).await.unwrap();
    assert_eq!(del_events.len(), 1);
    let del_evt = stream.next_event().await.unwrap().unwrap();
    assert_eq!(del_evt.blob_id, Some(BlobId::new("blob_d3").unwrap()));
    assert!(del_evt.state.is_synced());
    assert!(del_evt.version.is_none());

    // Simulate `410 Gone` gap where `blob_d1` and its conflict disappeared silently and
    // `blob_d4` appeared: full resync snapshot must prune vanished `blob_d1` and emit `blob_d4`.
    server.delete_blob_silently("ws_delta_01", "blob_d1");
    server.delete_blob_silently("ws_delta_01", "blob_d1_conflict-20261204");
    server.inject_remote_blob("ws_delta_01", "blob_d4", b"after-resync");
    server.push_fault(StatusCode::GONE, None, Some(":/delta"));

    let resync_events = backend.poll_workspace_delta(&ws).await.unwrap();
    assert!(
        resync_events
            .iter()
            .any(|e| e.blob_id == Some(BlobId::new("blob_d4").unwrap())
                && e.state.is_synced()
                && e.version.is_some())
    );
    assert!(
        resync_events
            .iter()
            .any(|e| e.blob_id == Some(BlobId::new("blob_d1").unwrap())
                && e.state.is_synced()
                && e.version.is_none()),
        "410 Gone full resync must prune vanished blobs instead of leaving ghosts"
    );
}

#[tokio::test]
async fn onedrive_background_delta_watcher_streams_remote_updates_live() {
    let server = MockGraphServer::start("tok_live_watch").await;
    let backend = build_backend(&server, "tok_live_watch", true);

    let ws = WorkspaceId::new("ws_live_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let mut watcher = backend.watch_sync_state(&ws).await.unwrap();

    server.inject_remote_blob("ws_live_01", "blob_remote_live", b"remote-ciphertext");

    let evt = tokio::time::timeout(Duration::from_secs(2), watcher.next_event())
        .await
        .expect("background /delta watcher should emit remote event within 2s")
        .unwrap()
        .unwrap();
    assert_eq!(evt.workspace_id, ws);
    assert_eq!(evt.blob_id, Some(BlobId::new("blob_remote_live").unwrap()));
    assert!(evt.state.is_synced());
    assert!(evt.version.is_some());
}

#[tokio::test]
async fn onedrive_security_hardening_https_redirects_cyclic_nextlink_and_chunked_reads() {
    let server = MockGraphServer::start("tok_hardening").await;

    // 1. Cleartext http:// is rejected unless `allow_insecure_http` is explicitly enabled.
    let insecure_err = OneDriveStorageBackend::new(
        OneDriveConfig::new().with_graph_base_url(&server.base_url),
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_hardening").unwrap(),
        )),
    )
    .unwrap_err();
    assert!(insecure_err.to_string().contains("insecure http://"));

    // 2. Explicit 302 redirect on GET :/content succeeds without forwarding Authorization,
    //    and `read_chunk_size` slices streamed downloads cleanly.
    let config = mock_config(&server, false).with_read_chunk_size(16);
    let backend = OneDriveStorageBackend::new(
        config,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_hardening").unwrap(),
        )),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_hardening_01").unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_redir_01").unwrap());
    backend.mount_workspace(&ws).await.unwrap();

    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec();
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(payload.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    server.set_use_download_url(false);
    server.set_redirect_content_downloads(true);
    let obj = backend.get_blob(&addr).await.unwrap();
    let mut stream = obj.stream;
    let mut chunks = Vec::new();
    let mut reassembled = Vec::new();
    while let Some(chunk) = stream.next_chunk().await {
        let c = chunk.unwrap();
        assert!(
            c.len() <= 16,
            "read_chunk_size must bound yielded chunk size"
        );
        reassembled.extend_from_slice(&c);
        chunks.push(c);
    }
    assert_eq!(reassembled, payload);
    assert!(chunks.len() >= 4);

    // 3. Redirect on a metadata endpoint (not :/content) is NOT followed under Policy::none().
    server.push_raw_fault(
        StatusCode::FOUND,
        "",
        Some("https://evil.example.com/steal"),
        Some("/Veil/ws_hardening_01/blob_redir_01"),
    );
    assert!(backend.head_blob(&addr).await.is_err());

    // 4. Cyclic `@odata.nextLink` in `/children` is rejected instead of infinite-looping.
    server.set_cyclic_children_next_link(true);
    let cycle_err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(cycle_err.to_string().contains("cyclic @odata.nextLink"));
    server.set_cyclic_children_next_link(false);

    // 5. Malformed JSON on a URL containing `?tempauth=` redacts the query token in errors.
    server.push_raw_fault(
        StatusCode::OK,
        "not-valid-json",
        None,
        Some("/Veil/ws_hardening_01/blob_redir_01"),
    );
    let json_err = backend.head_blob(&addr).await.unwrap_err();
    assert!(!json_err.to_string().contains("$select="));
}

#[tokio::test]
async fn onedrive_zero_plaintext_wire_assertions() {
    let server = MockGraphServer::start("tok_zero_plaintext").await;
    server.set_use_download_url(true);
    let config = mock_config(&server, false)
        .with_simple_upload_limit(32)
        .with_upload_chunk_size(ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT);
    let backend = OneDriveStorageBackend::new(
        config,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok_zero_plaintext").unwrap(),
        )),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_0194f1e0-aaaa-bbbb").unwrap();
    let small_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_0194f1e0-1111").unwrap());
    let large_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_0194f1e0-2222").unwrap());
    backend.mount_workspace(&ws).await.unwrap();

    let m_small = backend
        .put_blob_atomic(
            &small_addr,
            BlobStream::from_bytes(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let m_large = backend
        .put_blob_atomic(
            &large_addr,
            BlobStream::from_bytes(vec![0x5A; ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT + 100]),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let _ = backend.head_blob(&small_addr).await.unwrap();
    let _ = backend
        .get_blob(&small_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let _ = backend.list_blobs(&ws).await.unwrap();
    let _ = backend.poll_workspace_delta(&ws).await.unwrap();
    backend
        .delete_blob(&small_addr, Some(&m_small.version))
        .await
        .unwrap();
    backend
        .delete_blob(&large_addr, Some(&m_large.version))
        .await
        .unwrap();

    let forbidden_headers = [
        "content-disposition",
        "x-filename",
        "x-original-filename",
        "x-document-title",
        "x-veil-plaintext",
        "x-ms-meta-filename",
    ];
    let forbidden_substrings = [
        ".docx",
        ".pdf",
        ".xlsx",
        "report",
        "confidential",
        "description",
        "fileSystemInfo",
    ];

    let requests = server.recorded_requests();
    assert!(!requests.is_empty());

    for req in &requests {
        for forbidden in forbidden_headers {
            assert!(
                !req.headers.contains_key(forbidden),
                "forbidden header `{forbidden}` found on {} {}",
                req.method,
                req.path
            );
        }

        assert_eq!(
            req.headers.get("user-agent").map(String::as_str),
            Some("veil-storage/0.1")
        );

        for bad in forbidden_substrings {
            assert!(
                !req.path
                    .to_ascii_lowercase()
                    .contains(&bad.to_ascii_lowercase()),
                "forbidden token `{bad}` in path `{}`",
                req.path
            );
            if let Some(ref q) = req.query {
                assert!(
                    !q.to_ascii_lowercase().contains(&bad.to_ascii_lowercase()),
                    "forbidden token `{bad}` in query `{q}`"
                );
            }
        }

        if req.method == "PUT" {
            assert_eq!(
                req.headers.get("content-type").map(String::as_str),
                Some(BLOB_CONTENT_TYPE),
                "all blob uploads must use application/octet-stream"
            );
        }
        if req.path.ends_with(":/createUploadSession") {
            let body_json: Value = serde_json::from_slice(&req.body).unwrap();
            let top_obj = body_json.as_object().unwrap();
            assert_eq!(top_obj.len(), 1);
            let item_obj = top_obj["item"].as_object().unwrap();
            assert_eq!(item_obj.len(), 1);
            assert!(
                item_obj.contains_key("@microsoft.graph.conflictBehavior"),
                "createUploadSession body must ONLY carry @microsoft.graph.conflictBehavior"
            );
        }

        if req.path.starts_with("/v1.0/upload-session/") || req.path.starts_with("/v1.0/download/")
        {
            assert!(
                !req.headers.contains_key("authorization"),
                "pre-authenticated URL {} must not carry Authorization header",
                req.path
            );
        }

        if let Some((_, after_veil)) = req.path.split_once(":/Veil/") {
            let item_part = after_veil.split(":/").next().unwrap_or(after_veil);
            let parts: Vec<&str> = item_part.split('/').filter(|s| !s.is_empty()).collect();
            assert!(!parts.is_empty() && parts.len() <= 2);
            assert!(WorkspaceId::new(parts[0]).is_ok());
            if parts.len() == 2 {
                assert!(BlobId::new(parts[1]).is_ok());
            }
        }
    }
}
