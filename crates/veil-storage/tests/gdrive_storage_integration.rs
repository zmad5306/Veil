//! Comprehensive async integration tests for [`GoogleDriveStorageBackend`] (HLR §2, §4; Issue #30).
//!
//! Runs against an in-process mocked Google Drive API v3 HTTP server (`axum`) verifying:
//! - Workspace folder isolation across `appDataFolder`, dedicated `Veil` folder, and
//!   Shared Drive (`supportsAllDrives=true`) root partitions.
//! - Multi-chunk resumable uploads (`uploadType=resumable`, `Content-Range`, `308 Resume Incomplete`),
//!   0-byte uploads, streaming `alt=media` downloads, and `DELETE <session_uri>` cancellation on error.
//! - Optimistic concurrency via `headRevisionId` / `ETag` (`If-Match`), `WriteCondition::IfNotExists`
//!   (including concurrent duplicate detection + cleanup), and `404` -> `StorageError::NotFound`.
//! - Paginated `list_blobs` via `nextPageToken` in deterministic ascending `BlobId` order.
//! - Async OAuth [`TokenProvider`] single `401` refresh-and-retry without infinite loops or token leaks.
//! - Change-token sync observation (`watch_sync_state` via `changes/startPageToken` + `changes.list`),
//!   HTTP `429` / `403 rateLimitExceeded` backoff, workspace isolation, and duplicate conflict detection.
//! - Strict zero-plaintext metadata inspection across every recorded Drive API request.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::time::timeout;
use veil_storage::{
    BLOB_CONTENT_TYPE, BlobAddress, BlobId, BlobStream, BoxFuture, GOOGLE_DRIVE_FOLDER_MIME_TYPE,
    GoogleDriveConfig, GoogleDriveRoot, GoogleDriveStorageBackend,
    GoogleDriveTokenProvider as TokenProvider, StaticTokenProvider, StorageBackend, StorageError,
    SyncEvent, SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockDriveFile {
    id: String,
    name: String,
    mime_type: String,
    parents: Vec<String>,
    content: Vec<u8>,
    revision: u64,
    created_time: String,
    modified_time: String,
    trashed: bool,
    omit_head_revision_id: bool,
}

impl MockDriveFile {
    fn head_revision_id(&self) -> String {
        format!("rev_{}", self.revision)
    }

    fn etag_header(&self) -> String {
        if self.omit_head_revision_id {
            format!("\"http_etag_v{}\"", self.revision)
        } else {
            format!("\"{}\"", self.head_revision_id())
        }
    }

    fn matches_if_match(&self, raw_if_match: &str) -> Result<bool, StatusCode> {
        let trimmed = raw_if_match.trim();
        if trimmed == "*" {
            return Ok(true);
        }
        // Enforce RFC 9110 §13.1.1: If-Match must be `*` or a quoted entity-tag `"..."`.
        if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if trimmed == self.etag_header() {
            return Ok(true);
        }
        if self.omit_head_revision_id && trimmed == format!("\"v{}\"", self.revision) {
            return Ok(true);
        }
        Ok(false)
    }

    fn to_json(&self) -> Value {
        let mut obj = json!({
            "id": self.id,
            "name": self.name,
            "size": self.content.len().to_string(),
            "mimeType": self.mime_type,
            "version": self.revision.to_string(),
            "createdTime": self.created_time,
            "modifiedTime": self.modified_time,
            "trashed": self.trashed,
            "parents": self.parents,
        });
        if !self.omit_head_revision_id
            && let Some(map) = obj.as_object_mut()
        {
            map.insert(
                "headRevisionId".to_owned(),
                Value::String(self.head_revision_id()),
            );
        }
        obj
    }
}

#[derive(Debug, Clone)]
struct MockUploadSession {
    target_file_id: Option<String>,
    name: Option<String>,
    mime_type: String,
    parents: Vec<String>,
    expected_if_match: Option<String>,
    buffer: Vec<u8>,
    cancelled: bool,
    completed: bool,
}

#[derive(Debug, Clone)]
struct MockChangeRecord {
    token: u64,
    removed: bool,
    file_id: String,
    file: Option<MockDriveFile>,
}

#[derive(Debug, Clone)]
enum InjectedFault {
    TooManyRequests { retry_after: Option<&'static str> },
    RateLimitForbidden,
    PreconditionFailedOnNextChunk,
    InternalServerError,
    ServiceUnavailable { retry_after: Option<&'static str> },
    RedirectTo { location: &'static str },
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct MockDriveState {
    valid_token: String,
    next_id: u64,
    next_change_token: u64,
    files: BTreeMap<String, MockDriveFile>,
    sessions: BTreeMap<String, MockUploadSession>,
    changes: Vec<MockChangeRecord>,
    requests: Vec<RecordedRequest>,
    cancelled_sessions: usize,
    enforce_if_none_match: bool,
    inject_duplicate_on_create: bool,
    inject_duplicate_folder_on_create: bool,
    omit_head_revision_on_empty: bool,
    override_upload_location: Option<String>,
    faults: VecDeque<(String, InjectedFault)>,
}

impl MockDriveState {
    fn new(valid_token: &str) -> Self {
        Self {
            valid_token: valid_token.to_owned(),
            next_id: 1,
            next_change_token: 1,
            files: BTreeMap::new(),
            sessions: BTreeMap::new(),
            changes: Vec::new(),
            requests: Vec::new(),
            cancelled_sessions: 0,
            enforce_if_none_match: false,
            inject_duplicate_on_create: false,
            inject_duplicate_folder_on_create: false,
            omit_head_revision_on_empty: false,
            override_upload_location: None,
            faults: VecDeque::new(),
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}_{id:04}")
    }

    fn record_change(&mut self, file_id: String, removed: bool, file: Option<MockDriveFile>) {
        let token = self.next_change_token;
        self.next_change_token += 1;
        self.changes.push(MockChangeRecord {
            token,
            removed,
            file_id,
            file,
        });
    }

    fn pop_fault(&mut self, path_prefix: &str) -> Option<InjectedFault> {
        let idx = self
            .faults
            .iter()
            .position(|(prefix, _)| path_prefix.starts_with(prefix.as_str()))?;
        self.faults.remove(idx).map(|(_, fault)| fault)
    }
}

struct MockDriveServer {
    base_url: String,
    state: Arc<Mutex<MockDriveState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockDriveServer {
    async fn start(valid_token: &str) -> std::io::Result<Self> {
        let state = Arc::new(Mutex::new(MockDriveState::new(valid_token)));
        let app = Router::new()
            .route(
                "/drive/v3/files",
                get(handle_list_files).post(handle_create_metadata_file),
            )
            .route(
                "/drive/v3/files/{file_id}",
                get(handle_get_file).delete(handle_delete_file),
            )
            .route(
                "/drive/v3/changes/startPageToken",
                get(handle_start_page_token),
            )
            .route("/drive/v3/changes", get(handle_list_changes))
            .route(
                "/upload/drive/v3/files",
                post(handle_initiate_create_upload),
            )
            .route(
                "/upload/drive/v3/files/{file_id}",
                any(handle_initiate_update_upload),
            )
            .route(
                "/upload/drive/v3/sessions/{session_id}",
                any(handle_upload_session),
            )
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(Self {
            base_url: format!("http://{addr}"),
            state,
            handle,
        })
    }

    fn api_base_url(&self) -> String {
        format!("{}/drive/v3", self.base_url)
    }

    fn upload_base_url(&self) -> String {
        format!("{}/upload/drive/v3", self.base_url)
    }

    fn config(&self, root: GoogleDriveRoot) -> GoogleDriveConfig {
        GoogleDriveConfig::new(root)
            .with_endpoints(self.api_base_url(), self.upload_base_url())
            .with_allow_insecure_http(true)
            .with_watch_poll_interval(Duration::from_millis(25))
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
    }

    fn set_valid_token(&self, token: &str) {
        token.clone_into(
            &mut self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .valid_token,
        );
    }

    fn push_fault(&self, path_prefix: &str, fault: InjectedFault) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .faults
            .push_back((path_prefix.to_owned(), fault));
    }

    fn set_inject_duplicate_on_create(&self, enable: bool) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .inject_duplicate_on_create = enable;
    }

    fn set_inject_duplicate_folder_on_create(&self, enable: bool) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .inject_duplicate_folder_on_create = enable;
    }

    fn set_omit_head_revision_on_empty(&self, enable: bool) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .omit_head_revision_on_empty = enable;
    }

    fn set_override_upload_location(&self, location: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .override_upload_location = location;
    }

    fn set_enforce_if_none_match(&self, enable: bool) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enforce_if_none_match = enable;
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests
            .clone()
    }

    fn cancelled_sessions(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cancelled_sessions
    }

    fn active_files_in_folder(&self, folder_id: &str) -> Vec<MockDriveFile> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .files
            .values()
            .filter(|f| !f.trashed && f.parents.iter().any(|p| p == folder_id))
            .cloned()
            .collect()
    }

    fn active_folders_named(&self, name: &str) -> Vec<MockDriveFile> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .files
            .values()
            .filter(|f| {
                !f.trashed && f.mime_type == GOOGLE_DRIVE_FOLDER_MIME_TYPE && f.name == name
            })
            .cloned()
            .collect()
    }

    fn inject_remote_file(
        &self,
        folder_id: &str,
        name: &str,
        content: Vec<u8>,
        mime_type: &str,
    ) -> MockDriveFile {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let id = st.alloc_id("remote_file");
        let file = MockDriveFile {
            id: id.clone(),
            name: name.to_owned(),
            mime_type: mime_type.to_owned(),
            parents: vec![folder_id.to_owned()],
            content,
            revision: 1,
            created_time: "2026-12-04T12:00:00Z".to_owned(),
            modified_time: "2026-12-04T12:00:00Z".to_owned(),
            trashed: false,
            omit_head_revision_id: false,
        };
        st.files.insert(id.clone(), file.clone());
        st.record_change(id, false, Some(file.clone()));
        file
    }

    fn update_remote_file(&self, file_id: &str, new_content: Vec<u8>) -> Option<MockDriveFile> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let updated = {
            let file = st.files.get_mut(file_id)?;
            file.content = new_content;
            file.revision += 1;
            file.modified_time = format!("2026-12-04T12:00:{:02}Z", file.revision.min(59));
            file.clone()
        };
        st.record_change(file_id.to_owned(), false, Some(updated.clone()));
        Some(updated)
    }

    fn reparent_remote_file(
        &self,
        file_id: &str,
        new_parents: Vec<String>,
    ) -> Option<MockDriveFile> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let updated = {
            let file = st.files.get_mut(file_id)?;
            file.parents = new_parents;
            file.revision += 1;
            file.modified_time = format!("2026-12-04T12:02:{:02}Z", file.revision.min(59));
            file.clone()
        };
        st.record_change(file_id.to_owned(), false, Some(updated.clone()));
        Some(updated)
    }

    fn remove_remote_file(&self, file_id: &str) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = st.files.remove(file_id);
        st.record_change(file_id.to_owned(), true, None);
    }
}

impl Drop for MockDriveServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn record_and_authorize(
    state: &Arc<Mutex<MockDriveState>>,
    method: &Method,
    path: &str,
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), Response> {
    let mut header_map = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    st.requests.push(RecordedRequest {
        method: method.to_string(),
        path: path.to_owned(),
        query: query.clone(),
        headers: header_map.clone(),
        body: body.to_vec(),
    });

    let expected_auth = format!("Bearer {}", st.valid_token);
    if header_map.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401, "message": "Invalid Credentials" } })),
        )
            .into_response());
    }

    if let Some(fault) = st.pop_fault(path) {
        match fault {
            InjectedFault::TooManyRequests { retry_after } => {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({ "error": { "code": 429, "message": "Rate Limit Exceeded" } })),
                )
                    .into_response();
                if let Some(val) = retry_after {
                    resp.headers_mut()
                        .insert("retry-after", HeaderValue::from_static(val));
                }
                return Err(resp);
            }
            InjectedFault::RateLimitForbidden => {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": {
                            "code": 403,
                            "message": "User Rate Limit Exceeded",
                            "errors": [{ "reason": "userRateLimitExceeded" }]
                        }
                    })),
                )
                    .into_response());
            }
            InjectedFault::PreconditionFailedOnNextChunk => {
                return Err((
                    StatusCode::PRECONDITION_FAILED,
                    Json(json!({ "error": { "code": 412, "message": "Precondition Failed" } })),
                )
                    .into_response());
            }
            InjectedFault::InternalServerError => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": { "code": 500, "message": "Backend Error" } })),
                )
                    .into_response());
            }
            InjectedFault::ServiceUnavailable { retry_after } => {
                let mut resp = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": { "code": 503, "message": "Service Unavailable" } })),
                )
                    .into_response();
                if let Some(val) = retry_after {
                    resp.headers_mut()
                        .insert("retry-after", HeaderValue::from_static(val));
                }
                return Err(resp);
            }
            InjectedFault::RedirectTo { location } => {
                let mut resp = StatusCode::FOUND.into_response();
                resp.headers_mut()
                    .insert("location", HeaderValue::from_static(location));
                return Err(resp);
            }
        }
    }

    Ok(())
}

fn matches_drive_query(file: &MockDriveFile, q: &str) -> bool {
    for clause in q.split(" and ") {
        let c = clause.trim();
        if c == "trashed = false" && file.trashed {
            return false;
        }
        if let Some(rest) = c.strip_prefix("name = '")
            && let Some(expected_name) = rest.strip_suffix('\'')
            && file.name != expected_name.replace("\\'", "'").replace("\\\\", "\\")
        {
            return false;
        }
        if let Some(rest) = c.strip_prefix("mimeType = '")
            && let Some(expected_mime) = rest.strip_suffix('\'')
            && file.mime_type != expected_mime
        {
            return false;
        }
        if let Some(rest) = c.strip_prefix("mimeType != '")
            && let Some(excluded_mime) = rest.strip_suffix('\'')
            && file.mime_type == excluded_mime
        {
            return false;
        }
        if let Some(rest) = c.strip_prefix('\'')
            && let Some(parent_id) = rest.strip_suffix("' in parents")
            && !file.parents.iter().any(|p| p == parent_id)
        {
            return false;
        }
    }
    true
}

async fn handle_list_files(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if let Err(resp) = record_and_authorize(
        &state,
        &Method::GET,
        "/drive/v3/files",
        &query,
        &headers,
        &[],
    ) {
        return resp;
    }

    let q = query.get("q").cloned().unwrap_or_default();
    let page_size = query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);
    let offset = query
        .get("pageToken")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    let st = state.lock().unwrap_or_else(PoisonError::into_inner);
    let matched: Vec<Value> = st
        .files
        .values()
        .filter(|f| matches_drive_query(f, &q))
        .map(MockDriveFile::to_json)
        .collect();

    let end = (offset + page_size).min(matched.len());
    let page_items = if offset < matched.len() {
        matched[offset..end].to_vec()
    } else {
        Vec::new()
    };
    let next_token = (end < matched.len()).then(|| end.to_string());

    Json(json!({
        "nextPageToken": next_token,
        "files": page_items,
    }))
    .into_response()
}

async fn handle_create_metadata_file(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(resp) = record_and_authorize(
        &state,
        &Method::POST,
        "/drive/v3/files",
        &query,
        &headers,
        &body,
    ) {
        return resp;
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let name = payload["name"].as_str().unwrap_or_default().to_owned();
    let mime_type = payload["mimeType"]
        .as_str()
        .unwrap_or(BLOB_CONTENT_TYPE)
        .to_owned();
    let parents: Vec<String> = payload["parents"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    if st.inject_duplicate_folder_on_create && mime_type == GOOGLE_DRIVE_FOLDER_MIME_TYPE {
        st.inject_duplicate_folder_on_create = false;
        let earlier_id = st.alloc_id("folder_earlier");
        let earlier = MockDriveFile {
            id: earlier_id.clone(),
            name: name.clone(),
            mime_type: mime_type.clone(),
            parents: parents.clone(),
            content: Vec::new(),
            revision: 1,
            created_time: "2026-12-04T11:58:00Z".to_owned(),
            modified_time: "2026-12-04T11:58:00Z".to_owned(),
            trashed: false,
            omit_head_revision_id: false,
        };
        st.files.insert(earlier_id, earlier);
    }

    let id = st.alloc_id("folder");
    let file = MockDriveFile {
        id: id.clone(),
        name,
        mime_type,
        parents,
        content: Vec::new(),
        revision: 1,
        created_time: "2026-12-04T12:00:00Z".to_owned(),
        modified_time: "2026-12-04T12:00:00Z".to_owned(),
        trashed: false,
        omit_head_revision_id: false,
    };
    st.files.insert(id, file.clone());
    (StatusCode::OK, Json(file.to_json())).into_response()
}

async fn handle_get_file(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    Path(file_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let path = format!("/drive/v3/files/{file_id}");
    if let Err(resp) = record_and_authorize(&state, &Method::GET, &path, &query, &headers, &[]) {
        return resp;
    }

    let st = state.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(file) = st.files.get(&file_id).filter(|f| !f.trashed).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": 404, "message": "File not found" } })),
        )
            .into_response();
    };
    drop(st);

    let etag = file.etag_header();
    if query.get("alt").map(String::as_str) == Some("media") {
        let mut resp = (StatusCode::OK, file.content).into_response();
        resp.headers_mut()
            .insert("content-type", HeaderValue::from_static(BLOB_CONTENT_TYPE));
        if let Ok(val) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert("etag", val);
        }
        return resp;
    }

    let mut resp = (StatusCode::OK, Json(file.to_json())).into_response();
    if let Ok(val) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert("etag", val);
    }
    resp
}

async fn handle_delete_file(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    Path(file_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let path = format!("/drive/v3/files/{file_id}");
    if let Err(resp) = record_and_authorize(&state, &Method::DELETE, &path, &query, &headers, &[]) {
        return resp;
    }

    let if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(existing) = st.files.get(&file_id).filter(|f| !f.trashed).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": 404, "message": "File not found" } })),
        )
            .into_response();
    };

    if let Some(expected) = if_match {
        match existing.matches_if_match(&expected) {
            Ok(true) => {}
            Ok(false) => {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    Json(json!({ "error": { "code": 412, "message": "Precondition Failed" } })),
                )
                    .into_response();
            }
            Err(code) => return code.into_response(),
        }
    }

    st.files.remove(&file_id);
    st.record_change(file_id, true, None);
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_initiate_create_upload(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(resp) = record_and_authorize(
        &state,
        &Method::POST,
        "/upload/drive/v3/files",
        &query,
        &headers,
        &body,
    ) {
        return resp;
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let name = payload["name"].as_str().map(str::to_owned);
    let mime_type = payload["mimeType"]
        .as_str()
        .unwrap_or(BLOB_CONTENT_TYPE)
        .to_owned();
    let parents: Vec<String> = payload["parents"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let if_none_match = headers.get("if-none-match").and_then(|v| v.to_str().ok());

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    if st.enforce_if_none_match
        && if_none_match == Some("*")
        && let (Some(target_name), Some(parent)) = (&name, parents.first())
        && st
            .files
            .values()
            .any(|f| !f.trashed && &f.name == target_name && f.parents.contains(parent))
    {
        return (
            StatusCode::PRECONDITION_FAILED,
            Json(json!({ "error": { "code": 412, "message": "Already exists" } })),
        )
            .into_response();
    }

    let session_id = st.alloc_id("sess");
    st.sessions.insert(
        session_id.clone(),
        MockUploadSession {
            target_file_id: None,
            name,
            mime_type,
            parents,
            expected_if_match: None,
            buffer: Vec::new(),
            cancelled: false,
            completed: false,
        },
    );

    let location = st
        .override_upload_location
        .take()
        .unwrap_or_else(|| format!("/upload/drive/v3/sessions/{session_id}"));
    let mut resp = StatusCode::OK.into_response();
    if let Ok(val) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert("location", val);
    }
    resp
}

async fn handle_initiate_update_upload(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    Path(file_id): Path<String>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    let path = format!("/upload/drive/v3/files/{file_id}");
    if let Err(resp) = record_and_authorize(&state, &method, &path, &query, &headers, &body) {
        return resp;
    }
    if method != Method::PATCH {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(existing) = st.files.get(&file_id).filter(|f| !f.trashed).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": 404, "message": "File not found" } })),
        )
            .into_response();
    };

    if let Some(ref expected) = if_match {
        match existing.matches_if_match(expected) {
            Ok(true) => {}
            Ok(false) => {
                return (
                    StatusCode::PRECONDITION_FAILED,
                    Json(json!({ "error": { "code": 412, "message": "Precondition Failed" } })),
                )
                    .into_response();
            }
            Err(code) => return code.into_response(),
        }
    }

    let session_id = st.alloc_id("sess");
    st.sessions.insert(
        session_id.clone(),
        MockUploadSession {
            target_file_id: Some(file_id),
            name: Some(existing.name),
            mime_type: BLOB_CONTENT_TYPE.to_owned(),
            parents: existing.parents,
            expected_if_match: if_match,
            buffer: Vec::new(),
            cancelled: false,
            completed: false,
        },
    );

    let location = st
        .override_upload_location
        .take()
        .unwrap_or_else(|| format!("/upload/drive/v3/sessions/{session_id}"));
    let mut resp = StatusCode::OK.into_response();
    if let Ok(val) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert("location", val);
    }
    resp
}

fn parse_mock_content_range(
    content_range: &str,
    current_len: usize,
    body_len: usize,
) -> Result<bool, StatusCode> {
    if content_range == "bytes */0" {
        return if body_len == 0 {
            Ok(true)
        } else {
            Err(StatusCode::BAD_REQUEST)
        };
    }
    let rest = content_range
        .strip_prefix("bytes ")
        .ok_or(StatusCode::BAD_REQUEST)?;
    let (range_part, total_part) = rest.split_once('/').ok_or(StatusCode::BAD_REQUEST)?;
    let (start_s, end_s) = range_part.split_once('-').ok_or(StatusCode::BAD_REQUEST)?;
    let start = start_s
        .parse::<usize>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let end = end_s
        .parse::<usize>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if start != current_len || end + 1 != start + body_len {
        return Err(StatusCode::RANGE_NOT_SATISFIABLE);
    }
    if total_part == "*" {
        return Ok(false);
    }
    let total = total_part
        .parse::<usize>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(end + 1 == total)
}

fn finalize_mock_upload_session(
    st: &mut MockDriveState,
    finalized_session: MockUploadSession,
) -> Result<MockDriveFile, StatusCode> {
    let omit_head_rev = st.omit_head_revision_on_empty && finalized_session.buffer.is_empty();
    if let Some(target_id) = finalized_session.target_file_id {
        let updated = {
            let file = st.files.get_mut(&target_id).ok_or(StatusCode::NOT_FOUND)?;
            file.content = finalized_session.buffer;
            file.mime_type = finalized_session.mime_type;
            file.revision += 1;
            file.omit_head_revision_id = omit_head_rev;
            file.modified_time = format!("2026-12-04T12:01:{:02}Z", file.revision.min(59));
            file.clone()
        };
        st.record_change(target_id, false, Some(updated.clone()));
        return Ok(updated);
    }

    if st.inject_duplicate_on_create {
        st.inject_duplicate_on_create = false;
        let earlier_id = st.alloc_id("blob_earlier");
        let earlier = MockDriveFile {
            id: earlier_id.clone(),
            name: finalized_session.name.clone().unwrap_or_default(),
            mime_type: BLOB_CONTENT_TYPE.to_owned(),
            parents: finalized_session.parents.clone(),
            content: b"winner-ciphertext".to_vec(),
            revision: 1,
            created_time: "2026-12-04T11:59:00Z".to_owned(),
            modified_time: "2026-12-04T11:59:00Z".to_owned(),
            trashed: false,
            omit_head_revision_id: false,
        };
        st.files.insert(earlier_id.clone(), earlier.clone());
        st.record_change(earlier_id, false, Some(earlier));
    }

    let new_id = st.alloc_id("blob");
    let created = MockDriveFile {
        id: new_id.clone(),
        name: finalized_session.name.unwrap_or_default(),
        mime_type: finalized_session.mime_type,
        parents: finalized_session.parents,
        content: finalized_session.buffer,
        revision: 1,
        created_time: "2026-12-04T12:00:00Z".to_owned(),
        modified_time: "2026-12-04T12:00:00Z".to_owned(),
        trashed: false,
        omit_head_revision_id: omit_head_rev,
    };
    st.files.insert(new_id.clone(), created.clone());
    st.record_change(new_id, false, Some(created.clone()));
    Ok(created)
}

async fn handle_upload_session(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    Path(session_id): Path<String>,
    method: Method,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    let path = format!("/upload/drive/v3/sessions/{session_id}");
    if let Err(resp) = record_and_authorize(&state, &method, &path, &query, &headers, &body) {
        return resp;
    }

    let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
    if method == Method::DELETE {
        if let Some(sess) = st.sessions.get_mut(&session_id)
            && !sess.completed
            && !sess.cancelled
        {
            sess.cancelled = true;
            st.cancelled_sessions += 1;
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    if method != Method::PUT {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let content_range = headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let req_if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let Some(session_snapshot) = st.sessions.get(&session_id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if session_snapshot.cancelled || session_snapshot.completed {
        return StatusCode::GONE.into_response();
    }

    let active_if_match = req_if_match.or(session_snapshot.expected_if_match.clone());
    if let (Some(target_id), Some(expected)) = (
        session_snapshot.target_file_id.as_deref(),
        active_if_match.as_deref(),
    ) {
        match st.files.get(target_id).filter(|f| !f.trashed) {
            Some(live) => match live.matches_if_match(expected) {
                Ok(true) => {}
                Ok(false) => {
                    return (
                        StatusCode::PRECONDITION_FAILED,
                        Json(json!({ "error": { "code": 412, "message": "Precondition Failed" } })),
                    )
                        .into_response();
                }
                Err(code) => return code.into_response(),
            },
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": { "code": 404, "message": "File not found" } })),
                )
                    .into_response();
            }
        }
    }

    let is_final =
        match parse_mock_content_range(&content_range, session_snapshot.buffer.len(), body.len()) {
            Ok(flag) => flag,
            Err(code) => return code.into_response(),
        };

    let new_len = {
        let Some(sess) = st.sessions.get_mut(&session_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        sess.buffer.extend_from_slice(&body);
        sess.buffer.len()
    };

    if !is_final {
        let end_idx = new_len.saturating_sub(1);
        let mut resp = StatusCode::PERMANENT_REDIRECT.into_response();
        if let Ok(val) = HeaderValue::from_str(&format!("bytes=0-{end_idx}")) {
            resp.headers_mut().insert("range", val);
        }
        return resp;
    }

    let finalized_session = {
        let Some(sess) = st.sessions.get_mut(&session_id) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        sess.completed = true;
        sess.clone()
    };

    let finalized_file = match finalize_mock_upload_session(&mut st, finalized_session) {
        Ok(file) => file,
        Err(code) => return code.into_response(),
    };

    let etag = finalized_file.etag_header();
    let mut resp = (StatusCode::OK, Json(finalized_file.to_json())).into_response();
    if let Ok(val) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert("etag", val);
    }
    resp
}

async fn handle_start_page_token(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if let Err(resp) = record_and_authorize(
        &state,
        &Method::GET,
        "/drive/v3/changes/startPageToken",
        &query,
        &headers,
        &[],
    ) {
        return resp;
    }

    // Enforce Drive API v3 contract: `changes.getStartPageToken` rejects `spaces` and
    // `includeItemsFromAllDrives` (only `supportsAllDrives` and `driveId` are valid).
    if query.contains_key("spaces") || query.contains_key("includeItemsFromAllDrives") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": {
                    "code": 400,
                    "message": "Invalid query parameter for changes.getStartPageToken"
                }
            })),
        )
            .into_response();
    }

    let token = state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .next_change_token;
    Json(json!({ "startPageToken": token.to_string() })).into_response()
}

async fn handle_list_changes(
    State(state): State<Arc<Mutex<MockDriveState>>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if let Err(resp) = record_and_authorize(
        &state,
        &Method::GET,
        "/drive/v3/changes",
        &query,
        &headers,
        &[],
    ) {
        return resp;
    }

    let from_token = query
        .get("pageToken")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    let page_size = query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .max(1);

    let st = state.lock().unwrap_or_else(PoisonError::into_inner);
    let pending: Vec<&MockChangeRecord> = st
        .changes
        .iter()
        .filter(|c| c.token >= from_token)
        .collect();

    let take_count = pending.len().min(page_size);
    let slice = &pending[..take_count];
    let changes_json: Vec<Value> = slice
        .iter()
        .map(|c| {
            json!({
                "changeType": "file",
                "removed": c.removed,
                "time": "2026-12-04T12:05:00Z",
                "fileId": c.file_id,
                "file": c.file.as_ref().map(MockDriveFile::to_json),
            })
        })
        .collect();

    if take_count < pending.len() {
        let next_page = pending[take_count].token.to_string();
        Json(json!({
            "nextPageToken": next_page,
            "changes": changes_json,
        }))
        .into_response()
    } else {
        Json(json!({
            "newStartPageToken": st.next_change_token.to_string(),
            "changes": changes_json,
        }))
        .into_response()
    }
}

struct RotatingTokenProvider {
    current: Mutex<Zeroizing<String>>,
    next_token: Zeroizing<String>,
    refresh_calls: AtomicUsize,
    last_rejected: Mutex<Option<String>>,
    rotate_on_server: Option<(Arc<Mutex<MockDriveState>>, AtomicBool)>,
}

impl RotatingTokenProvider {
    fn new(initial: &str, next: &str) -> Self {
        Self {
            current: Mutex::new(Zeroizing::new(initial.to_owned())),
            next_token: Zeroizing::new(next.to_owned()),
            refresh_calls: AtomicUsize::new(0),
            last_rejected: Mutex::new(None),
            rotate_on_server: None,
        }
    }

    fn refresh_count(&self) -> usize {
        self.refresh_calls.load(Ordering::SeqCst)
    }

    fn last_rejected(&self) -> Option<String> {
        self.last_rejected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TokenProvider for RotatingTokenProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<Zeroizing<String>, StorageError>> {
        let tok = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move { Ok(tok) })
    }

    fn refresh_token<'a>(
        &'a self,
        rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, StorageError>> {
        Box::pin(async move {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            *self
                .last_rejected
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(rejected_token.to_owned());
            if let Some((ref state, ref flag)) = self.rotate_on_server
                && !flag.swap(true, Ordering::SeqCst)
            {
                state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .valid_token
                    .clone_from(&self.next_token);
            }
            let mut cur = self.current.lock().unwrap_or_else(PoisonError::into_inner);
            cur.clone_from(&self.next_token);
            Ok(cur.clone())
        })
    }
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
                None => return Err("sync stream closed before expected event".to_owned()),
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for expected Google Drive sync event".to_owned())?
}

async fn assert_unmounted_ops_rejected(
    backend: &Arc<dyn StorageBackend>,
    ws: &WorkspaceId,
    addr: &BlobAddress,
) -> Result<(), String> {
    if !matches!(
        backend.get_blob(addr).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ) {
        return Err("expected WorkspaceNotMounted on get_blob".to_owned());
    }
    if !matches!(
        backend
            .put_blob_atomic(
                addr,
                BlobStream::from_bytes(b"cipher".to_vec()),
                WriteCondition::Any,
            )
            .await,
        Err(StorageError::WorkspaceNotMounted(_))
    ) {
        return Err("expected WorkspaceNotMounted on put_blob_atomic".to_owned());
    }
    if !matches!(
        backend.list_blobs(ws).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ) {
        return Err("expected WorkspaceNotMounted on list_blobs".to_owned());
    }
    if !matches!(
        backend.delete_blob(addr, None).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ) {
        return Err("expected WorkspaceNotMounted on delete_blob".to_owned());
    }
    if !matches!(
        backend.watch_sync_state(ws).await,
        Err(StorageError::WorkspaceNotMounted(_))
    ) {
        return Err("expected WorkspaceNotMounted on watch_sync_state".to_owned());
    }
    Ok(())
}

#[tokio::test]
async fn workspace_folder_isolation_and_mount_lifecycle() {
    let server = MockDriveServer::start("tok_valid").await.unwrap();
    let token_provider = Arc::new(StaticTokenProvider::new("tok_valid"));
    let backend: Arc<dyn StorageBackend> = Arc::new(
        GoogleDriveStorageBackend::new(server.config(GoogleDriveRoot::default()), token_provider)
            .unwrap(),
    );

    let ws_a = WorkspaceId::new("ws_alpha_001").unwrap();
    let ws_b = WorkspaceId::new("ws_beta_002").unwrap();
    let blob_id = BlobId::new("blob_shared_name_01").unwrap();
    let addr_a = BlobAddress::new(ws_a.clone(), blob_id.clone());
    let addr_b = BlobAddress::new(ws_b.clone(), blob_id.clone());

    assert_unmounted_ops_rejected(&backend, &ws_a, &addr_a)
        .await
        .unwrap();

    backend.mount_workspace(&ws_a).await.unwrap();
    backend.mount_workspace(&ws_a).await.unwrap();
    assert!(backend.is_workspace_mounted(&ws_a).await.unwrap());
    assert!(!backend.is_workspace_mounted(&ws_b).await.unwrap());
    assert_eq!(
        backend.mounted_workspaces().await.unwrap(),
        vec![ws_a.clone()]
    );

    backend
        .put_blob_atomic(
            &addr_a,
            BlobStream::from_bytes(b"workspace-a-ciphertext".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert!(
        backend
            .get_blob(&addr_b)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );

    backend.mount_workspace(&ws_b).await.unwrap();
    backend
        .put_blob_atomic(
            &addr_b,
            BlobStream::from_bytes(b"workspace-b-ciphertext".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

    let (bytes_a, _) = backend
        .get_blob(&addr_a)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (bytes_b, _) = backend
        .get_blob(&addr_b)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(bytes_a, b"workspace-a-ciphertext");
    assert_eq!(bytes_b, b"workspace-b-ciphertext");

    backend.unmount_workspace(&ws_a).await.unwrap();
    backend.unmount_workspace(&ws_a).await.unwrap();
    assert!(!backend.is_workspace_mounted(&ws_a).await.unwrap());
    assert!(
        backend
            .get_blob(&addr_a)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );

    backend.mount_workspace(&ws_a).await.unwrap();
    let (restored_a, _) = backend
        .get_blob(&addr_a)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(restored_a, b"workspace-a-ciphertext");
}

#[tokio::test]
async fn root_partition_modes_app_data_and_shared_drive() {
    let server = MockDriveServer::start("tok_roots").await.unwrap();
    let token_provider = Arc::new(StaticTokenProvider::new("tok_roots"));

    let appdata_backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::clone(&token_provider) as Arc<dyn TokenProvider>,
    )
    .unwrap();
    let ws_app = WorkspaceId::new("ws_appdata_001").unwrap();
    appdata_backend.mount_workspace(&ws_app).await.unwrap();
    assert!(
        server
            .recorded_requests()
            .iter()
            .any(|r| r.query.get("spaces").map(String::as_str) == Some("appDataFolder"))
    );

    let shared_backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::SharedDrive {
            drive_id: "0AFSharedDrive123".to_owned(),
            root_folder_id: None,
        }),
        token_provider,
    )
    .unwrap();
    let ws_shared = WorkspaceId::new("ws_shared_001").unwrap();
    shared_backend.mount_workspace(&ws_shared).await.unwrap();
    assert!(server.recorded_requests().iter().any(|r| {
        r.query.get("supportsAllDrives").map(String::as_str) == Some("true")
            && r.query.get("includeItemsFromAllDrives").map(String::as_str) == Some("true")
            && r.query.get("corpora").map(String::as_str) == Some("drive")
            && r.query.get("driveId").map(String::as_str) == Some("0AFSharedDrive123")
    }));
}

#[tokio::test]
async fn resumable_chunked_upload_download_empty_blob_and_cancel_on_stream_error() {
    let server = MockDriveServer::start("tok_chunk").await.unwrap();
    let config = server
        .config(GoogleDriveRoot::AppDataFolder)
        .with_upload_chunk_size(4096);
    let backend =
        GoogleDriveStorageBackend::new(config, Arc::new(StaticTokenProvider::new("tok_chunk")))
            .unwrap();

    let ws = WorkspaceId::new("ws_resumable_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    let large_payload: Vec<u8> = (0..(25 * 1024))
        .map(|i| u8::try_from((i * 31 + 17) % 251).unwrap())
        .collect();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_large_chunked").unwrap());

    let put_meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes_chunked(&large_payload, 1500),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(
        put_meta.size_bytes,
        u64::try_from(large_payload.len()).unwrap()
    );
    assert_eq!(put_meta.content_type(), BLOB_CONTENT_TYPE);

    let chunk_puts: Vec<RecordedRequest> = server
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.starts_with("/upload/drive/v3/sessions/"))
        .collect();
    assert_eq!(chunk_puts.len(), 7);
    assert_eq!(
        chunk_puts[0]
            .headers
            .get("content-range")
            .map(String::as_str),
        Some("bytes 0-4095/*")
    );
    assert_eq!(
        chunk_puts[5]
            .headers
            .get("content-range")
            .map(String::as_str),
        Some("bytes 20480-24575/*")
    );
    assert_eq!(
        chunk_puts[6]
            .headers
            .get("content-range")
            .map(String::as_str),
        Some("bytes 24576-25599/25600")
    );

    let head = backend.head_blob(&addr).await.unwrap();
    assert_eq!(head.version, put_meta.version);
    assert_eq!(head.size_bytes, put_meta.size_bytes);

    let (downloaded, get_meta) = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(downloaded, large_payload);
    assert_eq!(get_meta.version, put_meta.version);

    let empty_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_empty_00").unwrap());
    let empty_meta = backend
        .put_blob_atomic(
            &empty_addr,
            BlobStream::empty(),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(empty_meta.size_bytes, 0);
    let (empty_bytes, _) = backend
        .get_blob(&empty_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(empty_bytes, Vec::<u8>::new());

    let failing_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_aborted_01").unwrap());
    let failing_stream = BlobStream::from_fallible_chunks([
        Ok(vec![0xAA; 5000]),
        Err(StorageError::StreamError(
            "simulated cipher stream failure".to_owned(),
        )),
    ]);
    let err = backend
        .put_blob_atomic(&failing_addr, failing_stream, WriteCondition::IfNotExists)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::StreamError(_)));
    assert_eq!(server.cancelled_sessions(), 1);
    assert!(
        backend
            .head_blob(&failing_addr)
            .await
            .unwrap_err()
            .is_not_found()
    );
}

#[tokio::test]
async fn optimistic_concurrency_if_match_and_delete_not_found() {
    let server = MockDriveServer::start("tok_cas").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server
            .config(GoogleDriveRoot::AppDataFolder)
            .with_upload_chunk_size(1024),
        Arc::new(StaticTokenProvider::new("tok_cas")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_cas_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_cas_01").unwrap());

    let missing_cas = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1".to_vec()),
            WriteCondition::IfMatch(VersionToken::new("rev_1").unwrap()),
        )
        .await
        .unwrap_err();
    assert!(missing_cas.is_conflict());

    let v1 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"payload-v1".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    assert_eq!(v1.version.as_str(), "rev_1");

    let dup_err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"payload-dup".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(dup_err.is_conflict());

    let v2 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"payload-v2".to_vec()),
            WriteCondition::IfMatch(v1.version.clone()),
        )
        .await
        .unwrap();
    assert_eq!(v2.version.as_str(), "rev_2");

    let stale_err = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"payload-stale".to_vec()),
            WriteCondition::IfMatch(v1.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(stale_err.is_conflict());

    server.push_fault(
        "/upload/drive/v3/sessions/",
        InjectedFault::PreconditionFailedOnNextChunk,
    );
    let mid_conflict = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"payload-race".to_vec()),
            WriteCondition::IfMatch(v2.version.clone()),
        )
        .await
        .unwrap_err();
    assert!(mid_conflict.is_conflict());
    assert!(server.cancelled_sessions() >= 1);

    let del_conflict = backend
        .delete_blob(&addr, Some(&v1.version))
        .await
        .unwrap_err();
    assert!(del_conflict.is_conflict());

    backend.delete_blob(&addr, Some(&v2.version)).await.unwrap();
    assert!(
        backend
            .delete_blob(&addr, None)
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert!(backend.get_blob(&addr).await.unwrap_err().is_not_found());
    assert!(backend.head_blob(&addr).await.unwrap_err().is_not_found());
}

#[tokio::test]
async fn optimistic_concurrency_if_not_exists_duplicate_race_cleanup() {
    let server = MockDriveServer::start("tok_race").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::new(StaticTokenProvider::new("tok_race")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_race_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let folder_id = backend.workspace_folder_id(&ws).unwrap();

    let race_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_race_create").unwrap());
    server.set_inject_duplicate_on_create(true);
    let race_err = backend
        .put_blob_atomic(
            &race_addr,
            BlobStream::from_bytes(b"loser-ciphertext".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(race_err.is_conflict());

    let remaining_for_race: Vec<_> = server
        .active_files_in_folder(&folder_id)
        .into_iter()
        .filter(|f| f.name == "blob_race_create")
        .collect();
    assert_eq!(remaining_for_race.len(), 1);
    assert_eq!(remaining_for_race[0].content, b"winner-ciphertext");

    server.set_enforce_if_none_match(true);
    let err_inm = backend
        .put_blob_atomic(
            &race_addr,
            BlobStream::from_bytes(b"another".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap_err();
    assert!(err_inm.is_conflict());
}

#[tokio::test]
async fn paginated_list_blobs_sorts_deterministically_and_filters_non_opaque_entries() {
    let server = MockDriveServer::start("tok_page").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server
            .config(GoogleDriveRoot::AppDataFolder)
            .with_list_page_size(2),
        Arc::new(StaticTokenProvider::new("tok_page")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_paginated_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let folder_id = backend.workspace_folder_id(&ws).unwrap();

    let names = [
        "blob_05", "blob_01", "blob_07", "blob_02", "blob_06", "blob_03", "blob_04",
    ];
    for name in names {
        let addr = BlobAddress::new(ws.clone(), BlobId::new(name).unwrap());
        backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(name.as_bytes().to_vec()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();
    }

    server.inject_remote_file(
        &folder_id,
        "quarterly-report.docx",
        b"not-a-veil-blob".to_vec(),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    );

    let listed = backend.list_blobs(&ws).await.unwrap();
    let ids: Vec<&str> = listed.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "blob_01", "blob_02", "blob_03", "blob_04", "blob_05", "blob_06", "blob_07"
        ]
    );

    let paginated_calls = server
        .recorded_requests()
        .into_iter()
        .filter(|r| {
            r.method == "GET" && r.path == "/drive/v3/files" && r.query.contains_key("pageToken")
        })
        .count();
    assert!(
        paginated_calls >= 3,
        "expected >= 3 paginated files.list requests, saw {paginated_calls}"
    );
}

#[tokio::test]
async fn oauth_401_single_refresh_retry_and_secret_non_leakage() {
    let expired_secret = "ya29.expired_super_secret_token_alpha";
    let fresh_secret = "ya29.fresh_super_secret_token_beta";

    let server = MockDriveServer::start(fresh_secret).await.unwrap();
    let provider = Arc::new(RotatingTokenProvider::new(expired_secret, fresh_secret));
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::clone(&provider) as Arc<dyn TokenProvider>,
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_oauth_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    assert_eq!(provider.refresh_count(), 1);
    assert_eq!(provider.last_rejected().as_deref(), Some(expired_secret));

    server.set_valid_token("ya29.completely_different_server_token");
    let failing_provider = Arc::new(RotatingTokenProvider::new(expired_secret, fresh_secret));
    let failing_backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::clone(&failing_provider) as Arc<dyn TokenProvider>,
    )
    .unwrap();

    let err = failing_backend.mount_workspace(&ws).await.unwrap_err();
    assert_eq!(failing_provider.refresh_count(), 1);
    let err_msg = err.to_string();
    assert!(err_msg.contains("401"));
    assert!(!err_msg.contains(expired_secret));
    assert!(!err_msg.contains(fresh_secret));
    let debug_str = format!("{failing_backend:?}");
    assert!(!debug_str.contains(expired_secret));
    assert!(!debug_str.contains(fresh_secret));
}

#[tokio::test]
async fn change_token_watch_sync_state_rate_limit_backoff_isolation_and_conflict() {
    let server = MockDriveServer::start("tok_watch").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server
            .config(GoogleDriveRoot::AppDataFolder)
            .with_list_page_size(2)
            .with_watch_poll_interval(Duration::from_millis(20))
            .with_backoff(Duration::from_millis(5), Duration::from_millis(25)),
        Arc::new(StaticTokenProvider::new("tok_watch")),
    )
    .unwrap();

    let ws_a = WorkspaceId::new("ws_watch_a").unwrap();
    let ws_b = WorkspaceId::new("ws_watch_b").unwrap();
    backend.mount_workspace(&ws_a).await.unwrap();
    backend.mount_workspace(&ws_b).await.unwrap();
    let folder_a = backend.workspace_folder_id(&ws_a).unwrap();
    let folder_b = backend.workspace_folder_id(&ws_b).unwrap();

    let mut stream_a = backend.watch_sync_state(&ws_a).await.unwrap();

    server.push_fault(
        "/drive/v3/changes",
        InjectedFault::TooManyRequests {
            retry_after: Some("0"),
        },
    );
    server.push_fault("/drive/v3/changes", InjectedFault::RateLimitForbidden);

    let _other_ws_file = server.inject_remote_file(
        &folder_b,
        "blob_other_ws",
        b"other".to_vec(),
        BLOB_CONTENT_TYPE,
    );
    let remote_file = server.inject_remote_file(
        &folder_a,
        "blob_watched_01",
        b"remote-v1".to_vec(),
        BLOB_CONTENT_TYPE,
    );

    let created_evt = recv_matching_event(&mut stream_a, |evt| {
        evt.blob_id.as_ref().map(BlobId::as_str) == Some("blob_watched_01")
            && evt.state == SyncState::Synced
            && evt.version.as_ref().map(VersionToken::as_str) == Some("rev_1")
    })
    .await
    .unwrap();
    assert_eq!(created_evt.workspace_id, ws_a);

    assert!(
        server
            .update_remote_file(&remote_file.id, b"remote-v2".to_vec())
            .is_some()
    );
    let updated_evt = recv_matching_event(&mut stream_a, |evt| {
        evt.blob_id.as_ref().map(BlobId::as_str) == Some("blob_watched_01")
            && evt.state == SyncState::Synced
            && evt.version.as_ref().map(VersionToken::as_str) == Some("rev_2")
    })
    .await
    .unwrap();
    assert_eq!(updated_evt.workspace_id, ws_a);

    let _dup_file = server.inject_remote_file(
        &folder_a,
        "blob_watched_01",
        b"conflicting-sibling".to_vec(),
        BLOB_CONTENT_TYPE,
    );
    let conflict_evt = recv_matching_event(&mut stream_a, |evt| {
        evt.blob_id.as_ref().map(BlobId::as_str) == Some("blob_watched_01")
            && evt.state == SyncState::Conflict
    })
    .await
    .unwrap();
    let detail = conflict_evt.conflict.as_ref().unwrap();
    assert_eq!(
        detail.local_version.as_ref().map(VersionToken::as_str),
        Some("rev_2")
    );
    assert_eq!(
        detail.remote_version.as_ref().map(VersionToken::as_str),
        Some("rev_1")
    );

    server.remove_remote_file(&remote_file.id);
    let deleted_evt = recv_matching_event(&mut stream_a, |evt| {
        evt.blob_id.as_ref().map(BlobId::as_str) == Some("blob_watched_01")
            && evt.state == SyncState::Synced
            && evt.version.is_none()
    })
    .await
    .unwrap();
    assert_eq!(deleted_evt.workspace_id, ws_a);

    backend.unmount_workspace(&ws_a).await.unwrap();
    let closed = timeout(Duration::from_secs(2), async {
        while let Some(item) = stream_a.next_event().await {
            let evt = item.unwrap();
            assert_eq!(evt.workspace_id, ws_a);
            assert_ne!(
                evt.blob_id.as_ref().map(BlobId::as_str),
                Some("blob_other_ws")
            );
        }
    })
    .await;
    assert!(closed.is_ok(), "watch stream should close on unmount");
}

fn verify_blind_drive_requests(requests: &[RecordedRequest]) -> Result<u64, String> {
    let forbidden_keys = [
        "description",
        "indexableText",
        "contentHints",
        "properties",
        "appProperties",
        "originalFilename",
        "title",
    ];
    let allowed_json_keys = ["name", "mimeType", "parents"];
    let inspected_json_payloads = AtomicU64::new(0);

    for req in requests {
        if !req.path.starts_with("/upload/drive/v3/sessions/")
            && req.query.get("supportsAllDrives").map(String::as_str) != Some("true")
        {
            return Err(format!(
                "request {} {} missing supportsAllDrives=true",
                req.method, req.path
            ));
        }

        if req
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.starts_with("application/json"))
        {
            inspected_json_payloads.fetch_add(1, Ordering::SeqCst);
            let json_val: Value = serde_json::from_slice(&req.body)
                .map_err(|err| format!("invalid JSON payload: {err}"))?;
            let Some(obj) = json_val.as_object() else {
                return Err("expected JSON object metadata payload".to_owned());
            };
            for key in obj.keys() {
                if !allowed_json_keys.contains(&key.as_str()) {
                    return Err(format!("unexpected non-blind JSON key `{key}`"));
                }
            }
            for forbidden in forbidden_keys {
                if obj.contains_key(forbidden) {
                    return Err(format!("forbidden metadata key `{forbidden}` found"));
                }
            }
            if req.path.starts_with("/upload/drive/v3/files") {
                if obj.get("mimeType").and_then(Value::as_str) != Some(BLOB_CONTENT_TYPE)
                    || req.headers.get("x-upload-content-type").map(String::as_str)
                        != Some(BLOB_CONTENT_TYPE)
                {
                    return Err(
                        "upload initiation must enforce application/octet-stream".to_owned()
                    );
                }
            } else if req.method == "POST"
                && req.path == "/drive/v3/files"
                && obj.get("mimeType").and_then(Value::as_str)
                    != Some(GOOGLE_DRIVE_FOLDER_MIME_TYPE)
            {
                return Err("folder creation must use Drive folder MIME type".to_owned());
            }
        }

        if req.method == "PUT"
            && req.path.starts_with("/upload/drive/v3/sessions/")
            && req.headers.get("content-type").map(String::as_str) != Some(BLOB_CONTENT_TYPE)
        {
            return Err("resumable chunk PUT must use application/octet-stream".to_owned());
        }
    }

    Ok(inspected_json_payloads.load(Ordering::SeqCst))
}

#[tokio::test]
async fn strict_zero_plaintext_metadata_request_inspection() {
    let server = MockDriveServer::start("tok_zk_audit").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server
            .config(GoogleDriveRoot::default())
            .with_upload_chunk_size(512),
        Arc::new(StaticTokenProvider::new("tok_zk_audit")),
    )
    .unwrap();

    let ws = WorkspaceId::random();
    let blob = BlobId::new("blob_zk_audit_99").unwrap();
    let addr = BlobAddress::new(ws.clone(), blob);

    backend.mount_workspace(&ws).await.unwrap();
    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![0x5C; 1200]),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let _ = backend.head_blob(&addr).await.unwrap();
    let _ = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let _ = backend.list_blobs(&ws).await.unwrap();
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(vec![0xA3; 300]),
            WriteCondition::IfMatch(meta.version),
        )
        .await
        .unwrap();
    backend.delete_blob(&addr, None).await.unwrap();

    let requests = server.recorded_requests();
    assert!(!requests.is_empty());
    let audited = verify_blind_drive_requests(&requests).unwrap();
    assert!(
        audited >= 4,
        "expected >= 4 JSON metadata requests to be audited, got {audited}"
    );
}

#[tokio::test]
async fn tls_enforcement_redirect_blocking_and_ssrf_location_rejection() {
    let server = MockDriveServer::start("tok_sec").await.unwrap();
    let provider: Arc<dyn TokenProvider> = Arc::new(StaticTokenProvider::new("tok_sec"));

    // 1. Plaintext HTTP base URLs are rejected unless `allow_insecure_http` is enabled.
    let insecure_cfg = GoogleDriveConfig::app_data_folder()
        .with_endpoints(server.api_base_url(), server.upload_base_url());
    assert!(GoogleDriveStorageBackend::new(insecure_cfg, Arc::clone(&provider)).is_err());

    let backend =
        GoogleDriveStorageBackend::new(server.config(GoogleDriveRoot::AppDataFolder), provider)
            .unwrap();
    let ws = WorkspaceId::new("ws_sec_01").unwrap();

    // 2. HTTP 302 redirects are NOT followed (`Policy::none()`) so bearer tokens never leak.
    server.push_fault(
        "/drive/v3/files",
        InjectedFault::RedirectTo {
            location: "http://127.0.0.1:1/exfiltrate",
        },
    );
    let redirect_err = backend.mount_workspace(&ws).await.unwrap_err();
    assert!(redirect_err.to_string().contains("302"));

    backend.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws, BlobId::new("blob_ssrf_01").unwrap());

    // 3. Cross-origin and protocol-relative resumable `Location` headers are rejected before PUT.
    for malicious in [
        "https://evil.example/upload/session/steal",
        "//evil.example/upload/session/steal",
        "http://127.0.0.1:1/upload/session/steal",
    ] {
        server.set_override_upload_location(Some(malicious.to_owned()));
        let err = backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(b"ciphertext".to_vec()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable(_)));
    }
    assert!(
        !server
            .recorded_requests()
            .iter()
            .any(|r| r.method == "PUT" && r.path.starts_with("/upload/drive/v3/sessions/"))
    );
}

#[tokio::test]
async fn concurrent_mount_and_duplicate_folder_reconciliation() {
    let server = MockDriveServer::start("tok_mount").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::default()),
        Arc::new(StaticTokenProvider::new("tok_mount")),
    )
    .unwrap();

    // Concurrent intra-process mounts for the same workspace converge on one Drive folder.
    let ws_a = WorkspaceId::new("ws_concurrent_mount_a").unwrap();
    let (r1, r2, r3, r4) = tokio::join!(
        backend.mount_workspace(&ws_a),
        backend.mount_workspace(&ws_a),
        backend.mount_workspace(&ws_a),
        backend.mount_workspace(&ws_a),
    );
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();
    r4.unwrap();
    assert_eq!(server.active_folders_named("Veil").len(), 1);
    assert_eq!(server.active_folders_named(ws_a.as_str()).len(), 1);

    // Cross-device race where an earlier sibling folder appears concurrently during creation:
    // client converges on the canonical earlier folder and deletes its newly created duplicate.
    let ws_b = WorkspaceId::new("ws_concurrent_mount_b").unwrap();
    server.set_inject_duplicate_folder_on_create(true);
    backend.mount_workspace(&ws_b).await.unwrap();

    let remaining = server.active_folders_named(ws_b.as_str());
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].id.starts_with("folder_earlier_"));
    assert_eq!(backend.workspace_folder_id(&ws_b).unwrap(), remaining[0].id);
}

#[tokio::test]
async fn zero_byte_without_head_revision_id_has_consistent_version_and_quoted_if_match() {
    let server = MockDriveServer::start("tok_empty_ver").await.unwrap();
    server.set_omit_head_revision_on_empty(true);
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::new(StaticTokenProvider::new("tok_empty_ver")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_zero_byte_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_empty_cas").unwrap());

    let v1 = backend
        .put_blob_atomic(&addr, BlobStream::empty(), WriteCondition::IfNotExists)
        .await
        .unwrap();
    assert_eq!(v1.version.as_str(), "v1");

    // head_blob and list_blobs must derive the exact same VersionToken (`v1`), never the raw HTTP ETag.
    assert_eq!(backend.head_blob(&addr).await.unwrap().version, v1.version);
    assert_eq!(
        backend.list_blobs(&ws).await.unwrap()[0].version,
        v1.version
    );

    // IfMatch update succeeds using RFC 9110 quoted If-Match and advances to v2 (still 0-byte).
    let v2 = backend
        .put_blob_atomic(
            &addr,
            BlobStream::empty(),
            WriteCondition::IfMatch(v1.version),
        )
        .await
        .unwrap();
    assert_eq!(v2.version.as_str(), "v2");

    // Conditional delete with v2 succeeds cleanly.
    backend.delete_blob(&addr, Some(&v2.version)).await.unwrap();

    let if_match_headers: Vec<String> = server
        .recorded_requests()
        .into_iter()
        .filter_map(|r| r.headers.get("if-match").cloned())
        .collect();
    assert!(if_match_headers.len() >= 2);
    for header in if_match_headers {
        assert!(
            header.starts_with('"') && header.ends_with('"'),
            "expected RFC 9110 quoted If-Match header, got `{header}`"
        );
    }
}

#[tokio::test]
async fn workspace_containment_evicts_reparented_and_orphaned_files() {
    let server = MockDriveServer::start("tok_contain").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::new(StaticTokenProvider::new("tok_contain")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_contain_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let folder_id = backend.workspace_folder_id(&ws).unwrap();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_moved_01").unwrap());
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"secret-blob".to_vec()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let file_id = server.active_files_in_folder(&folder_id)[0].id.clone();

    let mut watch = backend.watch_sync_state(&ws).await.unwrap();

    // Reparent the cached file outside `mounted.folder_id` (empty parents = orphaned).
    assert!(server.reparent_remote_file(&file_id, Vec::new()).is_some());

    // Watcher must evict the moved file and emit a removal event (`Synced`, `version: None`).
    let removed_evt = recv_matching_event(&mut watch, |evt| {
        evt.blob_id.as_ref().map(BlobId::as_str) == Some("blob_moved_01")
            && evt.state == SyncState::Synced
            && evt.version.is_none()
    })
    .await
    .unwrap();
    assert_eq!(removed_evt.workspace_id, ws);

    // Direct head_blob and get_blob MUST strictly reject moved/orphaned files as NotFound.
    assert!(backend.head_blob(&addr).await.unwrap_err().is_not_found());
    assert!(backend.get_blob(&addr).await.unwrap_err().is_not_found());
}

#[tokio::test]
async fn concurrent_any_create_reconciles_duplicates_without_wedging_blob() {
    let server = MockDriveServer::start("tok_any_race").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server.config(GoogleDriveRoot::AppDataFolder),
        Arc::new(StaticTokenProvider::new("tok_any_race")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_any_race_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let folder_id = backend.workspace_folder_id(&ws).unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_any_race").unwrap());

    // Simulate a concurrent sibling file appearing during `WriteCondition::Any` create.
    server.set_inject_duplicate_on_create(true);
    let meta = backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"concurrent-any-payload".to_vec()),
            WriteCondition::Any,
        )
        .await
        .unwrap();

    // Duplicate was cleaned up leaving exactly 1 canonical file; blob is never wedged.
    let remaining: Vec<_> = server
        .active_files_in_folder(&folder_id)
        .into_iter()
        .filter(|f| f.name == "blob_any_race")
        .collect();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        backend.head_blob(&addr).await.unwrap().version,
        meta.version
    );
    let (data, _) = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(data, b"winner-ciphertext");
    backend.delete_blob(&addr, None).await.unwrap();
}

#[tokio::test]
async fn transient_5xx_retries_watcher_init_order_and_change_page_persistence() {
    let server = MockDriveServer::start("tok_5xx").await.unwrap();
    let backend = GoogleDriveStorageBackend::new(
        server
            .config(GoogleDriveRoot::AppDataFolder)
            .with_upload_chunk_size(1024)
            .with_list_page_size(1)
            .with_watch_poll_interval(Duration::from_millis(20))
            .with_backoff(Duration::from_millis(5), Duration::from_millis(15)),
        Arc::new(StaticTokenProvider::new("tok_5xx")),
    )
    .unwrap();

    let ws = WorkspaceId::new("ws_5xx_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let folder_id = backend.workspace_folder_id(&ws).unwrap();

    // Inject transient 500 and 503 (Retry-After: 0) on resumable upload chunks -> must succeed.
    server.push_fault(
        "/upload/drive/v3/sessions/",
        InjectedFault::InternalServerError,
    );
    server.push_fault(
        "/upload/drive/v3/sessions/",
        InjectedFault::ServiceUnavailable {
            retry_after: Some("0"),
        },
    );
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_5xx_retry").unwrap());
    let payload = vec![0x42; 2500];
    backend
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(payload.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();
    let (downloaded, _) = backend
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(downloaded, payload);

    // Record request index before starting watcher to verify init order:
    // `changes/startPageToken` MUST precede the initial `files.list` snapshot.
    let pre_watch_len = server.recorded_requests().len();
    let mut stream = backend.watch_sync_state(&ws).await.unwrap();
    let init_reqs = &server.recorded_requests()[pre_watch_len..];
    let start_tok_pos = init_reqs
        .iter()
        .position(|r| r.path == "/drive/v3/changes/startPageToken")
        .unwrap();
    let snapshot_list_pos = init_reqs
        .iter()
        .position(|r| r.path == "/drive/v3/files")
        .unwrap();
    assert!(start_tok_pos < snapshot_list_pos);
    assert!(!init_reqs[start_tok_pos].query.contains_key("spaces"));
    assert!(
        !init_reqs[start_tok_pos]
            .query
            .contains_key("includeItemsFromAllDrives")
    );

    // Inject 2 remote changes with pageSize=1 and verify paginated delivery completes cleanly.
    server.inject_remote_file(&folder_id, "blob_pg_1", b"p1".to_vec(), BLOB_CONTENT_TYPE);
    server.inject_remote_file(&folder_id, "blob_pg_2", b"p2".to_vec(), BLOB_CONTENT_TYPE);
    let _ = recv_matching_event(&mut stream, |e| {
        e.blob_id.as_ref().map(BlobId::as_str) == Some("blob_pg_2") && e.state == SyncState::Synced
    })
    .await
    .unwrap();
}
