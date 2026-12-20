//! Phase 2 E2E Test Suite for GitHub Issue #194 — Zero-Knowledge Soft Edit Leases & Presence
//! (`veil-cli` `VeilApiClient` F9 and `veil-desktop` Rust F10–F11, Tiers 1–4).
//!
//! Covers all 46 Desktop/CLI test case IDs specified in `.agents/teamwork/TEST_INFRA.md`:
//! - **Tier 1 (15 cases):** `T1-F09-01`..`T1-F09-05`, `T1-F10-01`..`T1-F10-05`,
//!   `T1-F11-01`..`T1-F11-05`
//! - **Tier 2 (15 cases):** `T2-F09-01`..`T2-F09-05`, `T2-F10-01`..`T2-F10-05`,
//!   `T2-F11-01`..`T2-F11-05`
//! - **Tier 3 (9 cases):** `T3-06`, `T3-09`, `T3-11`, `T3-12`, `T3-13`, `T3-14`, `T3-16`,
//!   `T3-17`, `T3-18`
//! - **Tier 4 (7 cases):** `T4-01`, `T4-02`, `T4-04`, `T4-05`, `T4-06`, `T4-07`, `T4-08`

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode as AxumStatusCode};
use axum::response::Response;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::client::{MAX_API_ERROR_RESPONSE_BYTES, MAX_API_JSON_RESPONSE_BYTES};
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, CliError, DocumentEditLeaseResponseDto, EditLeaseEntryDto,
    EncryptedDeviceKeystore, GetEditLeaseResponseDto, KEYSTORE_FORMAT_VERSION_V3,
    PresignedEditLeaseRelease, ReleaseEditLeaseResponseDto, ScriptedSecretInput, SecretText,
    SessionStore, VeilApiClient, WorkspaceEditLeasesResponseDto, run_cli_with_io_and_clock,
};
use veil_core::{
    DEFAULT_EDIT_LEASE_TTL_SECS, DeviceId, LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID, ResourceId,
    UserId, WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceId,
};
use veil_crypto::{KdfParams, MemoryLockPolicy, PurgeRegistry};
use veil_desktop::{
    AcquireDocumentEditLeaseRequest, CreateOfficeDocumentRequest, CreateWikiPageRequest,
    DEFAULT_EDIT_LEASE_HEARTBEAT_INTERVAL, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DisplayProtectionConfig, DisplayProtectionEnforcement, DisplayProtectionManager,
    DocumentEditLeaseDto, DraftEditorKind, EditorApplyEditRequest, EditorEditOperation,
    EditorIoCloseRequest, EditorIoOpenRequest, EditorIoService, EditorRuntimeManager,
    EditorSaveDocumentRequest, ForceOverwriteDocumentSessionRequest,
    ListWorkspaceEditLeasesRequest, ListWorkspaceEntriesRequest, LoginRequest, LokBridgeConfig,
    LokBridgeManager, LokDocumentSessionRefRequest, LokOpenDocumentRequest, LokPostKeyRequest,
    LokPostMouseRequest, LokPostUnoCommandRequest, LokRenderTileRequest, LokSelectTextRequest,
    LokSetCellFormulaRequest, LokWorkerLaunchMode, NoopLokEventSink, OfficeDocumentFormat,
    OpenDocumentSessionRequest, ReleaseDocumentEditLeaseRequest, ReloadDocumentSessionRequest,
    RevokeAccountDeviceRequest, SaveDocumentAsCopyRequest, SaveDocumentDraftRequest,
    SessionLifecycleStatus, StorageBackendConfig, UnlockVaultRequest, UploadWorkspaceFilesRequest,
    VerifyTotpRequest, WorkspaceEditLeasesDto, acquire_document_edit_lease_inner,
    create_office_document_inner, force_overwrite_document_session_inner,
    handle_display_protection_loss, list_workspace_edit_leases_inner,
    lock_session_with_bounded_draft_flush, release_document_edit_lease_inner,
    reload_document_session_inner, revoke_account_device_inner, save_document_as_copy_inner,
    save_document_draft_inner, upload_workspace_files_from_paths_inner, wiki_create_page_inner,
};
use veil_lok_worker::{LokKeyEventType, LokMouseEventType, LokTextSelectionType};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureProtector,
};
use veil_server::{
    AppState, Argon2Config, AuditLogEntry, AuditStore as _, BOOTSTRAP_TOKEN_HEADER, Clock as _,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router, verify_audit_chain,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
    WorkspaceId as StorageWorkspaceId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "story-194-e2e-desktop-bootstrap-secret";

// ---------------------------------------------------------------------------
// SpyStorageBackend — Observes Write/Delete Calls for Read-Only Guarantees
// ---------------------------------------------------------------------------

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
        }
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn reset_counts(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
    }
}

impl<B: StorageBackend + Send + Sync> StorageBackend for SpyStorageBackend<B> {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.unmount_workspace(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<StorageWorkspaceId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        self.inner.get_blob(address)
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_blob_atomic(address, stream, condition)
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_blob(address, expected_version)
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.inner.watch_sync_state(workspace_id)
    }
}

// ---------------------------------------------------------------------------
// Programmable Axum Proxy (Telemetry, Fault Injection, Mid-.await Pause Gates)
// ---------------------------------------------------------------------------

type ProxyPauseGate = Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>;

#[derive(Debug, Clone)]
struct CapturedWireRecord {
    method: String,
    path_and_query: String,
    request_body: String,
    status: u16,
    response_body: String,
}

#[derive(Clone, Default)]
struct LeaseProxyControls {
    post_edit_lease_count: Arc<AtomicUsize>,
    delete_edit_lease_count: Arc<AtomicUsize>,
    get_edit_lease_count: Arc<AtomicUsize>,
    get_workspace_leases_count: Arc<AtomicUsize>,
    fail_post_edit_lease_503: Arc<AtomicBool>,
    force_post_clock_skew_401: Arc<AtomicBool>,
    delay_post_edit_lease_ms: Arc<AtomicU64>,
    delay_delete_edit_lease_ms: Arc<AtomicU64>,
    pause_post_edit_lease_gate: ProxyPauseGate,
    pause_delete_edit_lease_gate: ProxyPauseGate,
    pause_get_workspace_leases_gate: ProxyPauseGate,
    captured_wire: Arc<Mutex<Vec<CapturedWireRecord>>>,
}

impl LeaseProxyControls {
    fn reset_counts(&self) {
        self.post_edit_lease_count.store(0, Ordering::SeqCst);
        self.delete_edit_lease_count.store(0, Ordering::SeqCst);
        self.get_edit_lease_count.store(0, Ordering::SeqCst);
        self.get_workspace_leases_count.store(0, Ordering::SeqCst);
        self.captured_wire.lock().unwrap().clear();
    }

    fn arm_post_pause_gate(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.pause_post_edit_lease_gate.lock().unwrap() =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn arm_delete_pause_gate(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.pause_delete_edit_lease_gate.lock().unwrap() =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn arm_list_pause_gate(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.pause_get_workspace_leases_gate.lock().unwrap() =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn post_count(&self) -> usize {
        self.post_edit_lease_count.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_edit_lease_count.load(Ordering::SeqCst)
    }

    fn captured_wire_snapshot(&self) -> Vec<CapturedWireRecord> {
        self.captured_wire.lock().unwrap().clone()
    }
}

#[derive(Clone)]
struct LeaseProxyState {
    upstream_base_url: String,
    http: Client,
    controls: LeaseProxyControls,
    clock: Arc<TestClock>,
}

async fn lease_proxy_handler(
    State(state): State<LeaseProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
    let path_only = req.uri().path().to_owned();

    let is_single_lease = path_only.ends_with("/edit-lease");
    let is_list_leases = path_only.ends_with("/edit-leases");

    let headers_snapshot = req.headers().clone();
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let request_body_str = String::from_utf8_lossy(&body_bytes).into_owned();

    if is_single_lease && method == axum::http::Method::POST {
        state
            .controls
            .post_edit_lease_count
            .fetch_add(1, Ordering::SeqCst);
        let pause_gate = state
            .controls
            .pause_post_edit_lease_gate
            .lock()
            .unwrap()
            .take();
        if let Some((entered, release)) = pause_gate {
            entered.notify_one();
            release.notified().await;
        }
        let delay_ms = state
            .controls
            .delay_post_edit_lease_ms
            .load(Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        if state
            .controls
            .force_post_clock_skew_401
            .load(Ordering::SeqCst)
        {
            let body = serde_json::to_vec(&json!({
                "error": {
                    "code": "DPOP_CLOCK_SKEW_EXCEEDED",
                    "message": "simulated persistent clock skew rejection",
                    "server_time_utc": state.clock.now().to_rfc3339(),
                }
            }))
            .unwrap();
            let resp_str = String::from_utf8_lossy(&body).into_owned();
            state
                .controls
                .captured_wire
                .lock()
                .unwrap()
                .push(CapturedWireRecord {
                    method: method.as_str().to_owned(),
                    path_and_query,
                    request_body: request_body_str,
                    status: 401,
                    response_body: resp_str,
                });
            return Response::builder()
                .status(AxumStatusCode::UNAUTHORIZED)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
        }
        if state
            .controls
            .fail_post_edit_lease_503
            .load(Ordering::SeqCst)
        {
            let body = serde_json::to_vec(&json!({
                "error": {
                    "code": "SERVICE_UNAVAILABLE",
                    "message": "simulated lease store outage"
                }
            }))
            .unwrap();
            let resp_str = String::from_utf8_lossy(&body).into_owned();
            state
                .controls
                .captured_wire
                .lock()
                .unwrap()
                .push(CapturedWireRecord {
                    method: method.as_str().to_owned(),
                    path_and_query,
                    request_body: request_body_str,
                    status: 503,
                    response_body: resp_str,
                });
            return Response::builder()
                .status(AxumStatusCode::SERVICE_UNAVAILABLE)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
        }
    } else if is_single_lease && method == axum::http::Method::DELETE {
        state
            .controls
            .delete_edit_lease_count
            .fetch_add(1, Ordering::SeqCst);
        let pause_gate = state
            .controls
            .pause_delete_edit_lease_gate
            .lock()
            .unwrap()
            .take();
        if let Some((entered, release)) = pause_gate {
            entered.notify_one();
            release.notified().await;
        }
        let delay_ms = state
            .controls
            .delay_delete_edit_lease_ms
            .load(Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    } else if is_single_lease && method == axum::http::Method::GET {
        state
            .controls
            .get_edit_lease_count
            .fetch_add(1, Ordering::SeqCst);
    } else if is_list_leases && method == axum::http::Method::GET {
        state
            .controls
            .get_workspace_leases_count
            .fetch_add(1, Ordering::SeqCst);
        let pause_gate = state
            .controls
            .pause_get_workspace_leases_gate
            .lock()
            .unwrap()
            .take();
        if let Some((entered, release)) = pause_gate {
            entered.notify_one();
            release.notified().await;
        }
    }

    let target_url = format!("{}{}", state.upstream_base_url, path_and_query);
    let mut outbound = state.http.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
        &target_url,
    );
    for (name, val) in &headers_snapshot {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            continue;
        }
        outbound = outbound.header(name.as_str(), val.as_bytes());
    }
    if !body_bytes.is_empty() {
        outbound = outbound.body(body_bytes.to_vec());
    }

    let upstream_resp = outbound.send().await.unwrap();
    let status = AxumStatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let resp_bytes = upstream_resp.bytes().await.unwrap().to_vec();

    if is_single_lease || is_list_leases {
        state
            .controls
            .captured_wire
            .lock()
            .unwrap()
            .push(CapturedWireRecord {
                method: method.as_str().to_owned(),
                path_and_query,
                request_body: request_body_str,
                status: status.as_u16(),
                response_body: String::from_utf8_lossy(&resp_bytes).into_owned(),
            });
    }

    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(resp_bytes)).unwrap()
}

// ---------------------------------------------------------------------------
// Raw TCP Fault Listeners (Oversized Payloads & Connection Reset)
// ---------------------------------------------------------------------------

async fn spawn_oversized_response_server(
    status_line: &'static str,
    declared_len: usize,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let headers = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b' '; 16 * 1024];
                let mut remaining = declared_len;
                while remaining > 0 {
                    let to_write = remaining.min(chunk.len());
                    if stream.write_all(&chunk[..to_write]).await.is_err() {
                        break;
                    }
                    remaining -= to_write;
                }
            });
        }
    });
    (url, handle)
}

/// Spawns a raw loopback TCP proxy in front of `upstream_addr` that immediately closes/resets
/// connections whenever the HTTP request targets `POST .../edit-lease`, while forwarding all
/// other HTTP requests intact.
async fn spawn_post_edit_lease_reset_proxy(
    upstream_addr: SocketAddr,
    reset_count: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client_stream, _)) = listener.accept().await else {
                break;
            };
            let reset_counter = Arc::clone(&reset_count);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    let Ok(n) = client_stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let first_line = head.lines().next().unwrap_or("");
                let is_post_edit_lease =
                    first_line.starts_with("POST ") && first_line.contains("/edit-lease ");
                if is_post_edit_lease {
                    reset_counter.fetch_add(1, Ordering::SeqCst);
                    // Drop the TCP socket without writing any HTTP response bytes to trigger a
                    // real transport-layer unexpected EOF / connection reset in reqwest.
                    drop(client_stream);
                    return;
                }

                // Forward non-matching request transparently to upstream veil-server with
                // `Connection: close` so reqwest opens a fresh TCP connection for subsequent
                // requests (ensuring `POST .../edit-lease` is always inspected and reset).
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                let mut rewritten_head = String::new();
                let mut lines = head.split("\r\n");
                if let Some(req_line) = lines.next() {
                    rewritten_head.push_str(req_line);
                    rewritten_head.push_str("\r\n");
                }
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("connection:") {
                        continue;
                    }
                    rewritten_head.push_str(line);
                    rewritten_head.push_str("\r\n");
                }
                rewritten_head.push_str("Connection: close\r\n\r\n");
                if upstream.write_all(rewritten_head.as_bytes()).await.is_err() {
                    return;
                }
                if header_end < buf.len() && upstream.write_all(&buf[header_end..]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
            });
        }
    });
    (url, handle)
}

// ---------------------------------------------------------------------------
// Shared Security & Zero-Knowledge Assertions
// ---------------------------------------------------------------------------

fn assert_ipc_payload_contains_no_secrets(val: &Value, forbidden_secrets: &[&str]) {
    fn walk(node: &Value, forbidden: &[&str]) {
        match node {
            Value::Object(map) => {
                for (key, child) in map {
                    assert_ne!(
                        key, "lease_token",
                        "WebView IPC JSON must NEVER expose lease_token"
                    );
                    assert_ne!(
                        key, "holder_device_id",
                        "WebView IPC JSON must NEVER expose holder_device_id"
                    );
                    walk(child, forbidden);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, forbidden);
                }
            }
            Value::String(s) => {
                for secret in forbidden {
                    if !secret.is_empty() {
                        assert!(
                            !s.contains(secret),
                            "IPC JSON value leaked forbidden secret `{secret}` in `{s}`"
                        );
                    }
                }
            }
            _ => {}
        }
    }
    walk(val, forbidden_secrets);
}

fn assert_zero_plaintext_fragments_on_disk(root: &Path, sentinels: &[&str]) {
    fn walk(dir: &Path, sentinels: &[&str]) {
        if !dir.exists() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let path_str = path.to_string_lossy();
            for sentinel in sentinels {
                assert!(
                    !path_str.contains(sentinel),
                    "disk path `{path_str}` leaked sentinel `{sentinel}`"
                );
            }
            if path.is_dir() {
                walk(&path, sentinels);
            } else if path.is_file() {
                let bytes = fs::read(&path).unwrap_or_default();
                let lossy = String::from_utf8_lossy(&bytes);
                for sentinel in sentinels {
                    assert!(
                        !lossy.contains(sentinel),
                        "disk file `{}` leaked plaintext sentinel `{sentinel}`",
                        path.display()
                    );
                }
            }
        }
    }
    walk(root, sentinels);
}

fn assert_wire_and_audit_zero_knowledge(
    wire: &[CapturedWireRecord],
    audit_entries: &[AuditLogEntry],
    sentinels: &[&str],
) {
    for rec in wire {
        assert_ne!(
            rec.status, 500,
            "edit-lease HTTP wire record ({} {}) must never return 500",
            rec.method, rec.path_and_query
        );
        for sentinel in sentinels {
            assert!(
                !rec.path_and_query.contains(sentinel)
                    && !rec.request_body.contains(sentinel)
                    && !rec.response_body.contains(sentinel),
                "edit-lease HTTP wire record ({} {} -> {}) leaked sentinel `{sentinel}`",
                rec.method,
                rec.path_and_query,
                rec.status
            );
        }
    }
    let audit_json = serde_json::to_string(audit_entries).unwrap();
    for sentinel in sentinels {
        assert!(
            !audit_json.contains(sentinel),
            "server audit log leaked sentinel `{sentinel}`"
        );
    }
}

// ---------------------------------------------------------------------------
// Story #194 Desktop + Server E2E Harness
// ---------------------------------------------------------------------------

struct AdminActor {
    totp_secret: String,
    admin_config_dir: PathBuf,
    admin_device_id: String,
    admin_passphrase: String,
}

#[derive(Clone)]
struct ProvisionedUser {
    user_id: String,
    email: String,
    password: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

struct DesktopStack {
    state: Arc<DesktopAppState>,
    editor: Arc<EditorRuntimeManager>,
    editor_io: Arc<EditorIoService>,
    lok: Arc<LokBridgeManager>,
    spy_storage: Arc<SpyStorageBackend<NextcloudSyncBackend>>,
}

struct Story194DesktopHarness {
    server_addr: SocketAddr,
    server_url: String,
    proxy_url: String,
    proxy_controls: LeaseProxyControls,
    audit_store: Arc<InMemoryAuditStore>,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
    _proxy_handle: tokio::task::JoinHandle<()>,
}

impl Story194DesktopHarness {
    async fn spawn() -> Self {
        Self::spawn_with_config_override(|_| {}).await
    }

    async fn spawn_with_config_override<F>(override_cfg: F) -> Self
    where
        F: FnOnce(&mut ServerConfig),
    {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "7a".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x7a; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 900;
        config.totp_max_attempts = 40;
        config.totp_rate_limit_window_secs = 180;
        config.require_pq_hybrid_kem = true;
        config.require_device_pop = true;
        override_cfg(&mut config);

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            policy_store,
            key_vault,
            Arc::clone(&audit_store) as Arc<dyn veil_server::AuditStore>,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let router = build_router(state);

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server_url = format!("http://{server_addr}");
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let proxy_controls = LeaseProxyControls::default();
        let proxy_state = LeaseProxyState {
            upstream_base_url: server_url.clone(),
            http: Client::new(),
            controls: proxy_controls.clone(),
            clock: Arc::clone(&clock),
        };
        let proxy_router = Router::new()
            .fallback(lease_proxy_handler)
            .with_state(proxy_state);
        let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_url = format!("http://{proxy_addr}");
        let proxy_handle = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_router).await;
        });

        Self {
            server_addr,
            server_url,
            proxy_url,
            proxy_controls,
            audit_store,
            clock,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
            _proxy_handle: proxy_handle,
        }
    }

    fn cli_clock(&self) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now())
    }

    fn skewed_cli_clock(&self, skew_secs: i64) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now() + chrono::Duration::seconds(skew_secs))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.server_url, path)
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let secret = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(Algorithm::SHA1, 6, 1, 30, secret, None, "veil".to_owned());
        let secs = u64::try_from(self.clock.now().timestamp().max(0)).unwrap();
        totp.generate(secs)
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        args: &[&str],
        secret_input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.to_string_lossy().into_owned(),
            "--sync-root".to_owned(),
            self.sync_root.path().to_string_lossy().into_owned(),
        ];
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let cli = Cli::try_parse_from(argv).unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            secret_input,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap();
        serde_json::from_slice(&stdout).unwrap()
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminLeasePw!2026";
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret = enroll["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&secret);
        let confirm = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm.status(), StatusCode::OK);

        let admin_cfg = self.work_dir.path().join("cfg_admin_e2e");
        let admin_dev = "dev_admin_e2e_01".to_owned();
        let admin_pass = "AdminLeaseDpop!2026".to_owned();
        fs::create_dir_all(&admin_cfg).unwrap();

        self.advance_totp_window();
        let code_login = self.generate_totp_code(&secret);
        let mut login_in = ScriptedSecretInput::from_stdin_lines([password, &code_login]);
        let _ = self
            .run_cli(
                &admin_cfg,
                &[
                    "login",
                    "--email",
                    email,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut login_in,
            )
            .await;

        self.advance_totp_window();
        let code_enroll = self.generate_totp_code(&secret);
        let mut enroll_in =
            ScriptedSecretInput::from_stdin_lines([admin_pass.clone(), code_enroll]);
        let _ = self
            .run_cli(
                &admin_cfg,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    &admin_dev,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enroll_in,
            )
            .await;

        AdminActor {
            totp_secret: secret,
            admin_config_dir: admin_cfg,
            admin_device_id: admin_dev,
            admin_passphrase: admin_pass,
        }
    }

    async fn assign_workspace_role(
        &self,
        admin: &AdminActor,
        workspace_id: &str,
        target_user_id: &str,
        role: &str,
    ) {
        let store = SessionStore::new(admin.admin_config_dir.clone());
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let admin_dev = DeviceId::new(&admin.admin_device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new(&admin.admin_passphrase), &reg)
                .unwrap(),
        );
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);

        self.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(self.generate_totp_code(&admin.totp_secret)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &WorkspaceId::new(workspace_id).unwrap(),
            &UserId::new(target_user_id).unwrap(),
            role,
        )
        .await
        .unwrap();
        sess.purge();
    }

    async fn fetch_and_verify_audit_entries(&self) -> Vec<AuditLogEntry> {
        let entries = self.audit_store.list_audit_entries(None).await.unwrap();
        verify_audit_chain(&entries).expect("server audit hash chain must verify cleanly");
        entries
    }

    async fn provision_user(
        &self,
        tag: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{tag}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let user_id = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await["user_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        let mut totp_in = ScriptedSecretInput::from_stdin_lines([password]);
        let totp_secret = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut totp_in,
            )
            .await["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
        let confirm_code = self.generate_totp_code(&totp_secret);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code", &confirm_code],
                &mut empty_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let dev_json = self
            .run_cli(
                &config_dir,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut dev_in,
            )
            .await;
        let ks =
            EncryptedDeviceKeystore::load(Path::new(dev_json["keystore_path"].as_str().unwrap()))
                .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);

        ProvisionedUser {
            user_id,
            email: email.to_owned(),
            password: password.to_owned(),
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
        }
    }

    /// Enrolls a second v3 Ed25519 `DPoP` device for an existing user in a separate config directory.
    /// Call BEFORE `create_workspace` / `grant_workspace_member` so WKEK wraps for both devices.
    async fn enroll_second_device(
        &self,
        primary: &ProvisionedUser,
        tag: &str,
        second_device_id: &str,
        second_passphrase: &str,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{tag}"));
        fs::create_dir_all(&config_dir).unwrap();

        self.advance_totp_window();
        let login_code = self.generate_totp_code(&primary.totp_secret);
        let mut login_in =
            ScriptedSecretInput::from_stdin_lines([primary.password.clone(), login_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "login",
                    "--email",
                    &primary.email,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut login_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&primary.totp_secret);
        let mut dev_in =
            ScriptedSecretInput::from_stdin_lines([second_passphrase.to_owned(), dev_code]);
        let dev_json = self
            .run_cli(
                &config_dir,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    second_device_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut dev_in,
            )
            .await;
        let ks =
            EncryptedDeviceKeystore::load(Path::new(dev_json["keystore_path"].as_str().unwrap()))
                .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);

        ProvisionedUser {
            user_id: primary.user_id.clone(),
            email: primary.email.clone(),
            password: primary.password.clone(),
            device_id: second_device_id.to_owned(),
            totp_secret: primary.totp_secret.clone(),
            passphrase: second_passphrase.to_owned(),
            config_dir,
        }
    }

    async fn create_workspace(
        &self,
        admin: &AdminActor,
        owner: &ProvisionedUser,
        name: &str,
    ) -> String {
        self.advance_totp_window();
        let code = self.generate_totp_code(&owner.totp_secret);
        let mut create_in = ScriptedSecretInput::from_stdin_lines([code, owner.passphrase.clone()]);
        let ws_id = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--require-pq",
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut create_in,
            )
            .await["workspace_id"]
            .as_str()
            .unwrap()
            .to_owned();
        self.assign_workspace_role(admin, &ws_id, &owner.user_id, "owner")
            .await;

        self.advance_totp_window();
        let code2 = self.generate_totp_code(&owner.totp_secret);
        let mut mount_in = ScriptedSecretInput::from_stdin_lines([code2, owner.passphrase.clone()]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "mount",
                    "--workspace-id",
                    &ws_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut mount_in,
            )
            .await;
        ws_id
    }

    async fn grant_workspace_member(
        &self,
        owner: &ProvisionedUser,
        workspace_id: &str,
        member: &ProvisionedUser,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&owner.totp_secret);
        let mut add_in = ScriptedSecretInput::from_stdin_lines([owner.passphrase.clone(), code]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    workspace_id,
                    "--user-id",
                    &member.user_id,
                    "--role",
                    role,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_in,
            )
            .await;
    }

    fn build_desktop_stack_with_url(
        &self,
        config_dir: &Path,
        server_url: String,
        heartbeat_interval: Duration,
    ) -> DesktopStack {
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path().to_path_buf(),
        ))
        .unwrap();
        let spy_storage = Arc::new(SpyStorageBackend::wrap(nc));
        let state = Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url,
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::BestEffort,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap()
            .with_storage_backend(Arc::clone(&spy_storage) as Arc<dyn StorageBackend>)
            .with_edit_lease_heartbeat_interval(heartbeat_interval),
        );
        let editor = Arc::new(
            EditorRuntimeManager::new_with_sandbox_posture(state.sandbox_posture_manager())
                .unwrap(),
        );
        let _ed_hook = editor.attach_to_desktop_state(&state);
        let editor_io = Arc::new(EditorIoService::new());
        let _io_hook = editor_io.attach_to_desktop_state(&state);
        let lok = Arc::new(LokBridgeManager::with_config(
            LokBridgeConfig {
                launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
                ..LokBridgeConfig::default()
            },
            state.sandbox_posture_manager(),
        ));
        let _lok_hook = lok.attach_to_desktop_state(&state, &editor_io);
        DesktopStack {
            state,
            editor,
            editor_io,
            lok,
            spy_storage,
        }
    }

    fn build_desktop_stack(
        &self,
        config_dir: &Path,
        use_proxy: bool,
        heartbeat_interval: Duration,
    ) -> DesktopStack {
        let url = if use_proxy {
            self.proxy_url.clone()
        } else {
            self.server_url.clone()
        };
        self.build_desktop_stack_with_url(config_dir, url, heartbeat_interval)
    }

    fn attach_mock_display_protection(
        state: &DesktopAppState,
    ) -> (
        Arc<MockDisplayCaptureProtector>,
        Arc<DisplayProtectionManager>,
    ) {
        let protector = Arc::new(MockDisplayCaptureProtector::new_verified());
        let dp_mgr = Arc::new(
            DisplayProtectionManager::with_protector(
                DisplayProtectionConfig {
                    mode: DisplayCaptureMode::ExcludeFromCapture,
                    enforcement: DisplayProtectionEnforcement::StrictFailClosed,
                    host_platform: "windows".to_owned(),
                },
                protector.clone(),
            )
            .unwrap(),
        );
        dp_mgr
            .protect_synthetic("main", "win32", "window_created", Ok(()))
            .unwrap();
        state.attach_display_protection(Arc::clone(&dp_mgr));
        (protector, dp_mgr)
    }

    fn trip_display_protection_unhealthy(
        protector: &MockDisplayCaptureProtector,
        dp_mgr: &DisplayProtectionManager,
    ) {
        protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
        let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_detected");
    }

    fn restore_display_protection_healthy(
        protector: &MockDisplayCaptureProtector,
        dp_mgr: &DisplayProtectionManager,
    ) {
        protector.queue_query_result(Ok(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }));
        let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_restored");
    }

    async fn login_and_unlock(&self, state: &DesktopAppState, user: &ProvisionedUser) -> Uuid {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let dto = state
            .login(LoginRequest {
                email: user.email.clone(),
                password: SecretText::new(user.password.clone()),
                totp_code: Some(SecretText::new(code)),
            })
            .await
            .unwrap();
        assert_eq!(dto.status, SessionLifecycleStatus::Authenticated);
        let sid = dto.session_id.expect("authenticated session_id");
        let unlocked = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new(user.passphrase.clone()),
                device_id: Some(user.device_id.clone()),
            })
            .await
            .unwrap();
        assert!(unlocked.vault_unlocked);
        sid
    }

    async fn step_up(&self, state: &DesktopAppState, user: &ProvisionedUser) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let res = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        assert_eq!(res.status, SessionLifecycleStatus::Authenticated);
    }

    fn api_client_for_user(
        &self,
        user: &ProvisionedUser,
        target_url: &str,
        clock_override: Option<CliClock>,
    ) -> (VeilApiClient, SecretText, PurgeRegistry) {
        let store = SessionStore::new(user.config_dir.clone());
        let sess = store.load_for_server(&self.server_url).unwrap();
        let dev = DeviceId::new(&user.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(ks.unlock(&SecretText::new(&user.passphrase), &reg).unwrap());
        let api = VeilApiClient::new(target_url)
            .unwrap()
            .with_clock(clock_override.unwrap_or_else(|| self.cli_clock()))
            .with_dpop_signer(dev, kp);
        (api, sess.access_token, reg)
    }

    async fn step_up_token_for_api(
        &self,
        api: &VeilApiClient,
        access_token: &SecretText,
        totp_secret: &str,
    ) -> SecretText {
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        api.totp_verify(access_token, &SecretText::new(code))
            .await
            .unwrap()
            .step_up_token
    }

    async fn create_markdown_doc(
        &self,
        stack: &DesktopStack,
        owner: &ProvisionedUser,
        ws_id: &str,
        virtual_path: &str,
        content: &str,
    ) -> String {
        self.step_up(&stack.state, owner).await;
        wiki_create_page_inner(
            &stack.state,
            CreateWikiPageRequest {
                workspace_id: ws_id.to_owned(),
                virtual_path: virtual_path.to_owned(),
                initial_content: SecretText::new(content),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
                device_id: Some(owner.device_id.clone()),
                passphrase: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap()
        .resource_id
    }

    async fn create_txt_doc(
        &self,
        stack: &DesktopStack,
        owner: &ProvisionedUser,
        ws_id: &str,
        folder_path: &str,
        filename: &str,
        content: &str,
    ) -> String {
        self.step_up(&stack.state, owner).await;
        let staging_dir = tempfile::tempdir().unwrap();
        let txt_path = staging_dir.path().join(filename);
        fs::write(&txt_path, content).unwrap();
        let sid = stack.state.session_state().session_id;
        let res = upload_workspace_files_from_paths_inner(
            &stack.state,
            UploadWorkspaceFilesRequest {
                workspace_id: ws_id.to_owned(),
                folder_path: folder_path.to_owned(),
                passphrase: None,
                device_id: Some(owner.device_id.clone()),
                expected_session_id: sid,
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
            vec![txt_path],
        )
        .await
        .unwrap();
        assert_eq!(res.uploaded.len(), 1);
        res.uploaded[0].resource_id.clone()
    }

    async fn create_office_doc(
        &self,
        stack: &DesktopStack,
        owner: &ProvisionedUser,
        ws_id: &str,
        folder_path: &str,
        title: &str,
        format: OfficeDocumentFormat,
    ) -> String {
        self.step_up(&stack.state, owner).await;
        create_office_document_inner(
            &stack.state,
            CreateOfficeDocumentRequest {
                workspace_id: ws_id.to_owned(),
                folder_path: folder_path.to_owned(),
                title: title.to_owned(),
                format,
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
                device_id: Some(owner.device_id.clone()),
                passphrase: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap()
        .resource_id
    }

    async fn server_get_lease(
        &self,
        observer: &ProvisionedUser,
        ws_id: &str,
        res_id: &str,
    ) -> GetEditLeaseResponseDto {
        let (api, token, _reg) = self.api_client_for_user(observer, &self.server_url, None);
        api.get_document_edit_lease(
            &token,
            &WorkspaceId::new(ws_id).unwrap(),
            &ResourceId::new(res_id).unwrap(),
        )
        .await
        .unwrap()
    }

    async fn wait_for_lease_released(
        &self,
        observer: &ProvisionedUser,
        ws_id: &str,
        res_id: &str,
    ) -> bool {
        for _ in 0..40 {
            if !self.server_get_lease(observer, ws_id, res_id).await.active {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
        false
    }

    async fn assert_read_only_text_refusals(
        stack: &DesktopStack,
        doc_id: Uuid,
        sid: Uuid,
        ws_id: &str,
        res_id: &str,
    ) {
        let buf = stack
            .editor
            .get_buffer_for_session(&stack.state, doc_id, Some(sid))
            .unwrap();
        assert_eq!(buf.document_session_id, doc_id);

        let edit_err = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: doc_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: "unauthorized edit".to_owned(),
                    },
                },
            )
            .unwrap_err();
        assert_eq!(edit_err.ipc_code(), "capability_denied");

        let save_err = stack
            .editor_io
            .save_document(
                &stack.state,
                &stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: doc_id,
                    passphrase: None,
                    device_id: None,
                    expected_session_id: Some(sid),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(save_err.ipc_code(), "capability_denied");

        let draft_err = save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                editor_kind: Some(DraftEditorKind::Basic),
                markdown_content: None,
                force: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(draft_err.ipc_code(), "capability_denied");

        let copy_err = save_document_as_copy_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                device_id: None,
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(copy_err.ipc_code(), "capability_denied");

        let reload_err = reload_document_session_inner(
            &stack.state,
            &stack.editor,
            &stack.editor_io,
            &stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                device_id: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(reload_err.ipc_code(), "capability_denied");

        let overwrite_err = force_overwrite_document_session_inner(
            &stack.state,
            &stack.editor,
            &stack.editor_io,
            &stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                device_id: None,
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                confirm_overwrite: true,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(overwrite_err.ipc_code(), "capability_denied");
        let _ = (ws_id, res_id);
    }

    async fn assert_read_only_lok_refusals(stack: &DesktopStack, doc_id: Uuid, sid: Uuid) {
        let tile = stack
            .lok
            .render_tile(
                &stack.state,
                LokRenderTileRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    part: 0,
                    canvas_width_px: 128,
                    canvas_height_px: 128,
                    tile_pos_x_twips: 0,
                    tile_pos_y_twips: 0,
                    tile_width_twips: 1440,
                    tile_height_twips: 1440,
                },
            )
            .await
            .unwrap();
        assert!(!tile.rgba_bytes.is_empty());

        let key_err = stack
            .lok
            .post_key(
                &stack.state,
                &NoopLokEventSink,
                LokPostKeyRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    event_type: LokKeyEventType::KeyInput,
                    char_code: i32::from(b'X'),
                    key_code: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(key_err.ipc_code(), "capability_denied");

        let mouse_err = stack
            .lok
            .post_mouse(
                &stack.state,
                &NoopLokEventSink,
                LokPostMouseRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    event_type: LokMouseEventType::MouseButtonDown,
                    x_twips: 120,
                    y_twips: 120,
                    count: 1,
                    buttons: 1,
                    modifier: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(mouse_err.ipc_code(), "capability_denied");

        let uno_err = stack
            .lok
            .post_uno_command(
                &stack.state,
                &NoopLokEventSink,
                LokPostUnoCommandRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    command: ".uno:Bold".to_owned(),
                    arguments_json: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(uno_err.ipc_code(), "capability_denied");

        let formula_err = stack
            .lok
            .set_cell_formula(
                &stack.state,
                &NoopLokEventSink,
                LokSetCellFormulaRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    cell_address: Some("A1".to_owned()),
                    formula: SecretText::new("=SUM(1,2)"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(formula_err.ipc_code(), "capability_denied");

        let sel_err = stack
            .lok
            .select_text(
                &stack.state,
                &NoopLokEventSink,
                LokSelectTextRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    selection_type: LokTextSelectionType::Start,
                    x_twips: 100,
                    y_twips: 100,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(sel_err.ipc_code(), "capability_denied");

        let reset_err = stack
            .lok
            .reset_selection(
                &stack.state,
                &NoopLokEventSink,
                LokDocumentSessionRefRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(reset_err.ipc_code(), "capability_denied");

        let save_err = stack
            .lok
            .save_document(
                &stack.state,
                &stack.editor_io,
                EditorSaveDocumentRequest {
                    document_session_id: doc_id,
                    passphrase: None,
                    device_id: None,
                    expected_session_id: Some(sid),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(save_err.ipc_code(), "capability_denied");
        assert!(stack.lok.is_document_active(doc_id));
    }
}

// ===========================================================================
// TIER 1 — FEATURE COVERAGE (F9, F10, F11: 15 Test Cases)
// ===========================================================================

/// T1-F09-01: `VeilApiClient::acquire_document_edit_lease` with `Some(90)` against live loopback server.
#[tokio::test]
async fn t1_f09_01_veil_api_client_acquire_lease_with_explicit_ttl() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f0901",
            "alice.t1f0901@veil.test",
            "AliceLeasePw!901",
            "dev_alice_t1f0901",
            "AliceVault!901",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-01 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Plan.md", "Plan body")
        .await;

    let (api, token, _reg) = harness.api_client_for_user(&alice, &harness.server_url, None);
    let resp = api
        .acquire_document_edit_lease(
            &token,
            &WorkspaceId::new(&ws_id).unwrap(),
            &ResourceId::new(&res_id).unwrap(),
            Some(90),
        )
        .await
        .unwrap();

    assert!(resp.acquired);
    assert!(resp.is_self);
    assert_eq!(resp.workspace_id, ws_id);
    assert_eq!(resp.resource_id, res_id);
    assert_eq!(resp.holder_user_id, alice.user_id);
    let lease_tok = resp.lease_token.as_ref().expect("acquired lease_token");
    assert_ne!(lease_tok.expose_secret(), "");
    assert_eq!((resp.expires_at - resp.acquired_at).num_seconds(), 90);
}

/// T1-F09-02: `VeilApiClient::release_document_edit_lease` with `force=false` (self) & `force=true` (Owner + step-up).
#[tokio::test]
async fn t1_f09_02_veil_api_client_self_release_and_owner_force_release() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t1f0902",
            "owner.t1f0902@veil.test",
            "OwnerLeasePw!902",
            "dev_owner_t1f0902",
            "OwnerVault!902",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t1f0902",
            "bob.t1f0902@veil.test",
            "BobLeasePw!902",
            "dev_bob_t1f0902",
            "BobVault!902",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &owner, "F09-02 Workspace")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;
    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/Doc.md", "body")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    // Case A: Bob acquires & self-releases (force=false).
    let (bob_api, bob_token, _bob_reg) =
        harness.api_client_for_user(&bob, &harness.server_url, None);
    let acq = bob_api
        .acquire_document_edit_lease(&bob_token, &core_ws, &core_res, None)
        .await
        .unwrap();
    assert!(acq.acquired);

    let self_rel = bob_api
        .release_document_edit_lease(&bob_token, None, &core_ws, &core_res, false)
        .await
        .unwrap();
    assert!(self_rel.released);
    assert!(!self_rel.forced);
    assert_eq!(
        self_rel.previous_holder_user_id.as_deref(),
        Some(bob.user_id.as_str())
    );

    // Case B: Bob re-acquires; Owner force-releases with valid step-up token.
    let acq2 = bob_api
        .acquire_document_edit_lease(&bob_token, &core_ws, &core_res, None)
        .await
        .unwrap();
    assert!(acq2.acquired);

    let (owner_api, owner_token, _owner_reg) =
        harness.api_client_for_user(&owner, &harness.server_url, None);
    let step_up = harness
        .step_up_token_for_api(&owner_api, &owner_token, &owner.totp_secret)
        .await;
    let forced_rel = owner_api
        .release_document_edit_lease(&owner_token, Some(&step_up), &core_ws, &core_res, true)
        .await
        .unwrap();
    assert!(forced_rel.released);
    assert!(forced_rel.forced);
    assert_eq!(
        forced_rel.previous_holder_user_id.as_deref(),
        Some(bob.user_id.as_str())
    );
}

/// T1-F09-03: `VeilApiClient::get_document_edit_lease` before and after acquire.
#[tokio::test]
async fn t1_f09_03_veil_api_client_get_single_lease_before_and_after_acquire() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f0903",
            "alice.t1f0903@veil.test",
            "AliceLeasePw!903",
            "dev_alice_t1f0903",
            "AliceVault!903",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-03 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Single.md", "single")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();
    let (api, token, _reg) = harness.api_client_for_user(&alice, &harness.server_url, None);

    let before = api
        .get_document_edit_lease(&token, &core_ws, &core_res)
        .await
        .unwrap();
    assert!(!before.active);
    assert!(before.lease.is_none());

    let _ = api
        .acquire_document_edit_lease(&token, &core_ws, &core_res, None)
        .await
        .unwrap();

    let after = api
        .get_document_edit_lease(&token, &core_ws, &core_res)
        .await
        .unwrap();
    assert!(after.active);
    let entry = after.lease.expect("active lease entry");
    assert_eq!(entry.resource_id, res_id);
    assert_eq!(entry.holder_user_id, alice.user_id);
    assert!(entry.is_self);
}

/// T1-F09-04: `VeilApiClient::list_workspace_edit_leases` with `limit: None` and `limit: Some(1)`.
#[tokio::test]
async fn t1_f09_04_veil_api_client_list_workspace_leases_with_and_without_limit() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f0904",
            "alice.t1f0904@veil.test",
            "AliceLeasePw!904",
            "dev_alice_t1f0904",
            "AliceVault!904",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-04 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_1 = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/One.md", "1")
        .await;
    let res_2 = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Two.md", "2")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let (api, token, _reg) = harness.api_client_for_user(&alice, &harness.server_url, None);
    let _ = api
        .acquire_document_edit_lease(&token, &core_ws, &ResourceId::new(&res_1).unwrap(), None)
        .await
        .unwrap();
    let _ = api
        .acquire_document_edit_lease(&token, &core_ws, &ResourceId::new(&res_2).unwrap(), None)
        .await
        .unwrap();

    let all = api
        .list_workspace_edit_leases(&token, &core_ws, None)
        .await
        .unwrap();
    assert_eq!(all.workspace_id, ws_id);
    assert_eq!(all.leases.len(), 2);
    assert!(!all.truncated);

    let limited = api
        .list_workspace_edit_leases(&token, &core_ws, Some(1))
        .await
        .unwrap();
    assert_eq!(limited.leases.len(), 1);
    assert!(limited.truncated);
}

/// T1-F09-05: Redacted `Debug` on `DocumentEditLeaseResponseDto` / `PresignedEditLeaseRelease`
/// and public re-exports from `veil_cli`.
#[tokio::test]
async fn t1_f09_05_veil_api_client_dto_redacted_debug_and_public_reexports() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f0905",
            "alice.t1f0905@veil.test",
            "AliceLeasePw!905",
            "dev_alice_t1f0905",
            "AliceVault!905",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-05 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Redact.md", "secret")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();
    let (api, token, _reg) = harness.api_client_for_user(&alice, &harness.server_url, None);

    // Confirm all edit-lease DTO types are publicly importable from veil_cli root.
    let resp: DocumentEditLeaseResponseDto = api
        .acquire_document_edit_lease(&token, &core_ws, &core_res, None)
        .await
        .unwrap();
    let raw_lease_token = resp
        .lease_token
        .as_ref()
        .expect("lease_token")
        .expose_secret()
        .to_owned();
    let dbg_str = format!("{resp:?}");
    assert!(
        !dbg_str.contains(&raw_lease_token),
        "DocumentEditLeaseResponseDto Debug leaked raw lease_token"
    );
    assert!(
        dbg_str.contains("[REDACTED]"),
        "expected [REDACTED] marker in Debug output: {dbg_str}"
    );

    let presigned: PresignedEditLeaseRelease = api
        .presign_release_edit_lease(&token, &core_ws, &core_res)
        .unwrap();
    let presigned_dbg = format!("{presigned:?}");
    assert!(presigned_dbg.contains("[REDACTED]"));

    let single: GetEditLeaseResponseDto = api
        .get_document_edit_lease(&token, &core_ws, &core_res)
        .await
        .unwrap();
    let entry: EditLeaseEntryDto = single.lease.unwrap();
    assert_eq!(entry.resource_id, res_id);

    let list: WorkspaceEditLeasesResponseDto = api
        .list_workspace_edit_leases(&token, &core_ws, None)
        .await
        .unwrap();
    assert_eq!(list.leases.len(), 1);

    let released: ReleaseEditLeaseResponseDto = api
        .send_presigned_release_edit_lease(&token, &presigned)
        .await
        .unwrap();
    assert!(released.released);
}

/// T1-F10-01: `acquire_document_edit_lease_inner` returns `DocumentEditLeaseDto` with exact
/// `snake_case` JSON and zero `lease_token`.
#[tokio::test]
async fn t1_f10_01_ipc_acquire_document_edit_lease_returns_opaque_snake_case_dto() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1001",
            "alice.t1f1001@veil.test",
            "AliceLeasePw!1001",
            "dev_alice_t1f1001",
            "AliceVault!1001",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-01 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/IpcAcquire.md", "content")
        .await;

    let dto = acquire_document_edit_lease_inner(
        &stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: Some(90),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    assert!(dto.acquired);
    assert!(dto.is_self);
    assert_eq!(dto.workspace_id, ws_id);
    assert_eq!(dto.resource_id, res_id);
    assert_eq!(dto.holder_user_id, alice.user_id);

    let json_val = serde_json::to_value(&dto).unwrap();
    let obj = json_val.as_object().unwrap();
    for key in [
        "acquired",
        "workspace_id",
        "resource_id",
        "holder_user_id",
        "is_self",
        "acquired_at",
        "expires_at",
    ] {
        assert!(
            obj.contains_key(key),
            "missing expected snake_case key {key}"
        );
    }
    assert_ipc_payload_contains_no_secrets(&json_val, &[&alice.passphrase, &alice.password]);
}

/// T1-F10-02: `release_document_edit_lease_inner` with `force: false` releases caller's lease.
#[tokio::test]
async fn t1_f10_02_ipc_release_document_edit_lease_self_release() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1002",
            "alice.t1f1002@veil.test",
            "AliceLeasePw!1002",
            "dev_alice_t1f1002",
            "AliceVault!1002",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-02 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/IpcRelease.md", "content")
        .await;

    let _ = acquire_document_edit_lease_inner(
        &stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let rel = release_document_edit_lease_inner(
        &stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: false,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    assert!(rel.released);
    assert!(!rel.forced);
    assert_eq!(rel.workspace_id, ws_id);
    assert_eq!(rel.resource_id, res_id);
    assert_eq!(
        rel.previous_holder_user_id.as_deref(),
        Some(alice.user_id.as_str())
    );
    assert!(
        !harness
            .server_get_lease(&alice, &ws_id, &res_id)
            .await
            .active
    );
}

/// T1-F10-03: Workspace `admin` with step-up invokes `release_document_edit_lease_inner(force: true)`
/// and server audit log records `edit_lease.force_release` passing `verify_audit_chain`.
#[tokio::test]
async fn t1_f10_03_ipc_admin_force_release_with_step_up_and_audit_log() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t1f1003",
            "owner.t1f1003@veil.test",
            "OwnerLeasePw!1003",
            "dev_owner_t1f1003",
            "OwnerVault!1003",
        )
        .await;
    let ws_admin = harness
        .provision_user(
            "wsadmin_t1f1003",
            "wsadmin.t1f1003@veil.test",
            "WsAdminLeasePw!1003",
            "dev_wsadmin_t1f1003",
            "WsAdminVault!1003",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t1f1003",
            "alice.t1f1003@veil.test",
            "AliceLeasePw!1003",
            "dev_alice_t1f1003",
            "AliceVault!1003",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &owner, "F10-03 Workspace")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &ws_admin, "admin")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;

    let owner_stack = harness.build_desktop_stack(&owner.config_dir, true, Duration::from_secs(45));
    let _owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/AdminForce.md", "doc")
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let acq = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(acq.acquired);

    let ws_admin_stack =
        harness.build_desktop_stack(&ws_admin.config_dir, true, Duration::from_secs(45));
    let ws_admin_sid = harness
        .login_and_unlock(&ws_admin_stack.state, &ws_admin)
        .await;
    harness.step_up(&ws_admin_stack.state, &ws_admin).await;

    let forced = release_document_edit_lease_inner(
        &ws_admin_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(ws_admin_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released);
    assert!(forced.forced);
    assert_eq!(
        forced.previous_holder_user_id.as_deref(),
        Some(alice.user_id.as_str())
    );

    let audit_entries = harness.fetch_and_verify_audit_entries().await;
    let force_entry = audit_entries
        .iter()
        .find(|e| e.action == "edit_lease.force_release")
        .expect("edit_lease.force_release audit entry must exist");
    assert_eq!(force_entry.workspace_id.as_deref(), Some(ws_id.as_str()));
    assert_eq!(force_entry.resource_id.as_deref(), Some(res_id.as_str()));
    assert_eq!(force_entry.actor_user_id, ws_admin.user_id);
    let entry_json = serde_json::to_string(force_entry).unwrap();
    assert!(entry_json.contains(&alice.user_id));
    assert!(!entry_json.contains("lease_token"));
    assert!(!entry_json.contains("AdminForce.md"));
}

/// T1-F10-04: `list_workspace_edit_leases_inner` returns 2 entries with accurate `is_self`,
/// `truncated: false`, and zero `lease_token` or filename keys.
#[tokio::test]
async fn t1_f10_04_ipc_list_workspace_edit_leases_returns_accurate_presence() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1004",
            "alice.t1f1004@veil.test",
            "AliceLeasePw!1004",
            "dev_alice_t1f1004",
            "AliceVault!1004",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t1f1004",
            "bob.t1f1004@veil.test",
            "BobLeasePw!1004",
            "dev_bob_t1f1004",
            "BobVault!1004",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-04 Workspace")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let res_1 = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/SecretAlpha.md", "alpha")
        .await;
    let res_2 = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/SecretBeta.md", "beta")
        .await;

    let _ = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_1.clone(),
            ttl_secs: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    let _ = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_2.clone(),
            ttl_secs: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    let listed: WorkspaceEditLeasesDto = list_workspace_edit_leases_inner(
        &alice_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();

    assert_eq!(listed.workspace_id, ws_id);
    assert!(!listed.truncated);
    assert_eq!(listed.leases.len(), 2);
    let e1 = listed
        .leases
        .iter()
        .find(|e| e.resource_id == res_1)
        .unwrap();
    let e2 = listed
        .leases
        .iter()
        .find(|e| e.resource_id == res_2)
        .unwrap();
    assert!(e1.is_self);
    assert_eq!(e1.holder_user_id, alice.user_id);
    assert!(!e2.is_self);
    assert_eq!(e2.holder_user_id, bob.user_id);

    let json_val = serde_json::to_value(&listed).unwrap();
    assert_ipc_payload_contains_no_secrets(&json_val, &["SecretAlpha.md", "SecretBeta.md"]);
}

/// T1-F10-05: All 3 IPC command outputs contain zero secrets and request/response `Debug` redacts sensitive fields.
#[tokio::test]
async fn t1_f10_05_ipc_outputs_and_debug_formatting_leak_zero_secrets() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1005",
            "alice.t1f1005@veil.test",
            "AliceLeasePw!1005",
            "dev_alice_t1f1005",
            "AliceVault!1005",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-05 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let sentinel_plaintext = "SENTINEL_PLAINTEXT_F10_05";
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/NoLeaks.md", sentinel_plaintext)
        .await;

    let acq_req = AcquireDocumentEditLeaseRequest {
        workspace_id: ws_id.clone(),
        resource_id: res_id.clone(),
        ttl_secs: Some(120),
        expected_session_id: Some(sid),
    };
    let rel_req = ReleaseDocumentEditLeaseRequest {
        workspace_id: ws_id.clone(),
        resource_id: res_id.clone(),
        force: false,
        expected_session_id: Some(sid),
    };
    let list_req = ListWorkspaceEditLeasesRequest {
        workspace_id: ws_id.clone(),
        limit: Some(50),
        expected_session_id: Some(sid),
    };

    // Confirm Debug on all 3 request structs works and never exposes session UUIDs if redacted or secrets.
    let acq_req_dbg = format!("{acq_req:?}");
    let rel_req_dbg = format!("{rel_req:?}");
    let list_req_dbg = format!("{list_req:?}");
    assert!(acq_req_dbg.contains("AcquireDocumentEditLeaseRequest"));
    assert!(rel_req_dbg.contains("ReleaseDocumentEditLeaseRequest"));
    assert!(list_req_dbg.contains("ListWorkspaceEditLeasesRequest"));

    let acq_dto = acquire_document_edit_lease_inner(&stack.state, acq_req)
        .await
        .unwrap();
    let list_dto = list_workspace_edit_leases_inner(&stack.state, list_req)
        .await
        .unwrap();
    let rel_dto = release_document_edit_lease_inner(&stack.state, rel_req)
        .await
        .unwrap();

    let forbidden = [
        alice.password.as_str(),
        alice.passphrase.as_str(),
        alice.totp_secret.as_str(),
        sentinel_plaintext,
        "NoLeaks.md",
    ];
    for val in [
        serde_json::to_value(&acq_dto).unwrap(),
        serde_json::to_value(&list_dto).unwrap(),
        serde_json::to_value(&rel_dto).unwrap(),
    ] {
        assert_ipc_payload_contains_no_secrets(&val, &forbidden);
    }

    let combined_dbg = format!("{acq_dto:?} {list_dto:?} {rel_dto:?}");
    assert!(!combined_dbg.contains("lease_token"));
    for secret in forbidden {
        assert!(!combined_dbg.contains(secret));
    }
}

/// T1-F11-01: Opening unleased `.md`, `.txt`, and `.docx` (`InProcessMockPipe`) with
/// `read_only: false, skip_edit_lease: false` acquires leases and omits `lease_token`.
#[tokio::test]
async fn t1_f11_01_open_unleased_md_txt_docx_acquires_edit_leases() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1101",
            "alice.t1f1101@veil.test",
            "AliceLeasePw!1101",
            "dev_alice_t1f1101",
            "AliceVault!1101",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-01 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;

    let md_res = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Doc1101.md", "# Hello Markdown")
        .await;
    let txt_res = harness
        .create_txt_doc(
            &stack,
            &alice,
            &ws_id,
            "/",
            "Notes1101.txt",
            "Plain text body",
        )
        .await;
    let docx_res = harness
        .create_office_doc(
            &stack,
            &alice,
            &ws_id,
            "/",
            "Report1101",
            OfficeDocumentFormat::Docx,
        )
        .await;

    // 1. .md via EditorIoService
    let md_open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let md_lease = md_open.document.edit_lease.as_ref().expect(".md lease");
    assert!(md_lease.acquired && md_lease.is_self);
    assert_ipc_payload_contains_no_secrets(&serde_json::to_value(&md_open.document).unwrap(), &[]);

    // 2. .txt via EditorIoService
    let txt_open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let txt_lease = txt_open.document.edit_lease.as_ref().expect(".txt lease");
    assert!(txt_lease.acquired && txt_lease.is_self);
    assert_ipc_payload_contains_no_secrets(&serde_json::to_value(&txt_open.document).unwrap(), &[]);

    // 3. .docx via LokBridgeManager (InProcessMockPipe)
    let docx_open = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_lease = docx_open.document.edit_lease.as_ref().expect(".docx lease");
    assert!(docx_lease.acquired && docx_lease.is_self);
    assert_ipc_payload_contains_no_secrets(
        &serde_json::to_value(&docx_open.document).unwrap(),
        &[],
    );
}

/// T1-F11-02: Opening a document actively leased by `bob` succeeds non-blockingly with
/// `acquired: false, holder_user_id: bob, is_self: false` and starts ZERO heartbeats for `alice`.
#[tokio::test]
async fn t1_f11_02_open_contended_doc_returns_advisory_conflict_with_zero_heartbeat() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1102",
            "alice.t1f1102@veil.test",
            "AliceLeasePw!1102",
            "dev_alice_t1f1102",
            "AliceVault!1102",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t1f1102",
            "bob.t1f1102@veil.test",
            "BobLeasePw!1102",
            "dev_bob_t1f1102",
            "BobVault!1102",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-02 Workspace")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(60));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/Contended.md", "body")
        .await;

    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired);

    harness.proxy_controls.reset_counts();
    let alice_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    let lease = alice_open
        .document
        .edit_lease
        .as_ref()
        .expect("advisory conflict edit_lease");
    assert!(!lease.acquired);
    assert!(!lease.is_self);
    assert_eq!(lease.holder_user_id, bob.user_id);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(harness.proxy_controls.post_count(), 1);

    // Wait multiple heartbeat intervals and confirm zero renewal POSTs fired from Alice.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(harness.proxy_controls.post_count(), 1);
}

/// T1-F11-03: Opening with `read_only: true` OR `skip_edit_lease: true` emits ZERO `POST .../edit-lease`
/// calls and returns `edit_lease: None`.
#[tokio::test]
async fn t1_f11_03_open_read_only_and_skip_edit_lease_emit_zero_lease_posts() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1103",
            "alice.t1f1103@veil.test",
            "AliceLeasePw!1103",
            "dev_alice_t1f1103",
            "AliceVault!1103",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-03 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/SkipPost.md", "skip")
        .await;

    harness.proxy_controls.reset_counts();

    // (a) read_only: true
    let ro = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: true,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(ro.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(ro.edit_lease.is_none());
    assert_eq!(harness.proxy_controls.post_count(), 0);
    let _ = stack.state.close_document_session(ro.document_session_id);

    // (b) skip_edit_lease: true (Edit Anyway)
    let ea = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: true,
        })
        .await
        .unwrap();
    assert_eq!(ea.access_mode, CapabilityAccessMode::Editable);
    assert!(ea.edit_lease.is_none());
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
}

/// T1-F11-04: Default heartbeat constant is 45s; active editable tab renews `>= 2` times while
/// `Authenticated`, advancing server `expires_at` monotonically beyond `T0 + 120s`.
#[tokio::test]
async fn t1_f11_04_active_heartbeat_renews_monotonically_and_default_interval_is_45s() {
    assert_eq!(DEFAULT_EDIT_LEASE_HEARTBEAT_INTERVAL.as_secs(), 45);
    assert_eq!(DEFAULT_EDIT_LEASE_TTL_SECS, 120);

    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1104",
            "alice.t1f1104@veil.test",
            "AliceLeasePw!1104",
            "dev_alice_t1f1104",
            "AliceVault!1104",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-04 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Heartbeat.md", "hb")
        .await;

    harness.proxy_controls.reset_counts();
    let open = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let initial_lease = open.edit_lease.expect("acquired initial lease");
    assert!(initial_lease.acquired);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);
    let initial_expires = initial_lease.expires_at;

    // Advance TestClock by 45s and wait for renewal #1 to commit on the upstream server.
    harness.clock.advance_secs(45);
    let mut after_tick_1 = harness
        .server_get_lease(&alice, &ws_id, &res_id)
        .await
        .lease
        .expect("lease after tick 1");
    for _ in 0..80 {
        if after_tick_1.expires_at > initial_expires {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        after_tick_1 = harness
            .server_get_lease(&alice, &ws_id, &res_id)
            .await
            .lease
            .expect("lease after tick 1");
    }
    assert!(after_tick_1.expires_at > initial_expires);

    // Advance TestClock another 45s and wait for renewal #2 to commit on the upstream server.
    harness.clock.advance_secs(45);
    let mut after_tick_2 = harness
        .server_get_lease(&alice, &ws_id, &res_id)
        .await
        .lease
        .expect("lease after tick 2");
    for _ in 0..80 {
        if after_tick_2.expires_at > after_tick_1.expires_at {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        after_tick_2 = harness
            .server_get_lease(&alice, &ws_id, &res_id)
            .await
            .lease
            .expect("lease after tick 2");
    }
    assert!(
        harness.proxy_controls.post_count() >= 3,
        "expected initial acquire + >=2 renewals, got {}",
        harness.proxy_controls.post_count()
    );
    assert!(after_tick_2.expires_at > after_tick_1.expires_at);
}

/// T1-F11-05: Tab close stops heartbeat immediately, dispatches best-effort `DELETE .../edit-lease`,
/// and leaves server reporting `active: false`.
#[tokio::test]
async fn t1_f11_05_tab_close_stops_heartbeat_and_releases_lease_on_server() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1f1105",
            "alice.t1f1105@veil.test",
            "AliceLeasePw!1105",
            "dev_alice_t1f1105",
            "AliceVault!1105",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-05 Workspace")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(70));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/TabClose.md", "close me")
        .await;

    let open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);

    harness.proxy_controls.reset_counts();
    let closed = stack
        .editor_io
        .close_document(
            &stack.state,
            &stack.editor,
            EditorIoCloseRequest {
                document_session_id: open.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.document_session_closed);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .wait_for_lease_released(&alice, &ws_id, &res_id)
            .await,
        "server lease must be released after tab close"
    );
    assert!(harness.proxy_controls.delete_count() >= 1);

    let posts_after_close = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        harness.proxy_controls.post_count(),
        posts_after_close,
        "no further heartbeat POSTs allowed after tab close"
    );
}

// ===========================================================================
// TIER 2 — BOUNDARY & CORNER CASES (F9, F10, F11: 15 Test Cases)
// ===========================================================================

/// T2-F09-01: Bounded response reads reject `> 4 MiB` `200 OK` and gracefully cap `> 64 KiB` error bodies.
#[tokio::test]
async fn t2_f09_01_veil_api_client_bounded_response_reads_reject_oversized_payloads() {
    let harness = Story194DesktopHarness::spawn().await;
    let alice = harness
        .provision_user(
            "alice_t2f0901",
            "alice.t2f0901@veil.test",
            "AliceLeasePw!2901",
            "dev_alice_t2f0901",
            "AliceVault!2901",
        )
        .await;

    let ws_id = WorkspaceId::new("ws_00000000-0000-4000-8000-000000000901").unwrap();
    let res_id = ResourceId::new("res_00000000-0000-4000-8000-000000000901").unwrap();

    // Case A: > 4 MiB 200 OK response -> CliError::Transport with bounded-read message.
    let (ok_url, ok_handle) =
        spawn_oversized_response_server("200 OK", MAX_API_JSON_RESPONSE_BYTES + 256).await;
    let (api_a, token_a, _reg_a) = harness.api_client_for_user(&alice, &ok_url, None);
    let err_a = api_a
        .acquire_document_edit_lease(&token_a, &ws_id, &res_id, None)
        .await
        .unwrap_err();
    match err_a {
        CliError::Transport(msg) => {
            assert!(
                msg.contains("exceeded maximum allowed size"),
                "expected bounded-read error, got: {msg}"
            );
        }
        other => panic!("expected CliError::Transport for >4 MiB 200 OK, got: {other:?}"),
    }
    ok_handle.abort();

    // Case B: > 64 KiB 400 Bad Request error body -> bounded degradation to CliError::Server(400).
    let (err_url, err_handle) =
        spawn_oversized_response_server("400 Bad Request", MAX_API_ERROR_RESPONSE_BYTES + 256)
            .await;
    let (api_b, token_b, _reg_b) = harness.api_client_for_user(&alice, &err_url, None);
    let err_b = api_b
        .get_document_edit_lease(&token_b, &ws_id, &res_id)
        .await
        .unwrap_err();
    assert_eq!(err_b.http_status(), Some(400));
    err_handle.abort();
}

/// T2-F09-02: `VeilApiClient` preserves exact HTTP statuses and structured error codes for
/// `400 INVALID_EDIT_LEASE_TTL`, `400 RESERVED_MANIFEST_RESOURCE_ID`, `403`, `404`, and `429`.
#[tokio::test]
async fn t2_f09_02_veil_api_client_preserves_structured_server_error_statuses_and_codes() {
    let harness = Story194DesktopHarness::spawn_with_config_override(|cfg| {
        cfg.edit_lease_rate_limit_max_requests = 4;
        cfg.edit_lease_rate_limit_window_secs = 60;
    })
    .await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f0902",
            "alice.t2f0902@veil.test",
            "AliceLeasePw!2902",
            "dev_alice_t2f0902",
            "AliceVault!2902",
        )
        .await;
    let viewer = harness
        .provision_user(
            "viewer_t2f0902",
            "viewer.t2f0902@veil.test",
            "ViewerLeasePw!2902",
            "dev_viewer_t2f0902",
            "ViewerVault!2902",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-02 Errors Workspace")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &viewer, "viewer")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/Errors.md", "body")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    // 1. 400 INVALID_EDIT_LEASE_TTL
    let (alice_api, alice_token, _reg_a) =
        harness.api_client_for_user(&alice, &harness.server_url, None);
    let ttl_err = alice_api
        .acquire_document_edit_lease(&alice_token, &core_ws, &core_res, Some(5))
        .await
        .unwrap_err();
    assert_eq!(ttl_err.http_status(), Some(400));
    assert!(ttl_err.has_error_code("INVALID_EDIT_LEASE_TTL"));

    // 2. 400 RESERVED_MANIFEST_RESOURCE_ID (canonical and legacy)
    for manifest_id in [
        WORKSPACE_MANIFEST_RESOURCE_ID,
        LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
    ] {
        let manifest_err = alice_api
            .acquire_document_edit_lease(
                &alice_token,
                &core_ws,
                &ResourceId::new(manifest_id).unwrap(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(manifest_err.http_status(), Some(400));
        assert!(manifest_err.has_error_code("RESERVED_MANIFEST_RESOURCE_ID"));
    }

    // 3. 404 Not Found on missing resource
    let missing_err = alice_api
        .get_document_edit_lease(
            &alice_token,
            &core_ws,
            &ResourceId::new("res_missing_t2f0902").unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing_err.http_status(), Some(404));

    // 4. 403 Forbidden (Viewer attempting POST edit-lease)
    let (viewer_api, viewer_token, _reg_v) =
        harness.api_client_for_user(&viewer, &harness.server_url, None);
    let forbidden_err = viewer_api
        .acquire_document_edit_lease(&viewer_token, &core_ws, &core_res, None)
        .await
        .unwrap_err();
    assert_eq!(forbidden_err.http_status(), Some(403));

    // 5. 429 Rate Limited (exceed configured 4 req / 60s window for Alice)
    let mut saw_429 = false;
    for _ in 0..8 {
        match alice_api
            .get_document_edit_lease(&alice_token, &core_ws, &core_res)
            .await
        {
            Ok(_) => {}
            Err(err) if err.http_status() == Some(429) => {
                saw_429 = true;
                assert!(err.server_code().is_some());
                break;
            }
            Err(other) => panic!("unexpected error while triggering 429: {other:?}"),
        }
    }
    assert!(saw_429, "expected 429 rate-limit error from server");
}

/// T2-F09-03: Skewed `-180s` `VeilApiClient` performs single automatic clock-skew retry and succeeds;
/// if server persistently rejects skew, client retries at most once (2 total HTTP attempts) and fails cleanly.
#[tokio::test]
async fn t2_f09_03_veil_api_client_clock_skew_single_retry_and_max_retry_bound() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f0903",
            "alice.t2f0903@veil.test",
            "AliceLeasePw!2903",
            "dev_alice_t2f0903",
            "AliceVault!2903",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-03 Clock Skew")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Skew.md", "skew")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    // Case A: -180s skew transparently succeeds after 1 retry (2 total POSTs).
    harness.proxy_controls.reset_counts();
    let (skewed_api, token, _reg) = harness.api_client_for_user(
        &alice,
        &harness.proxy_url,
        Some(harness.skewed_cli_clock(-180)),
    );
    let resp = skewed_api
        .acquire_document_edit_lease(&token, &core_ws, &core_res, Some(90))
        .await
        .unwrap();
    assert!(resp.acquired);
    assert!(resp.is_self);
    assert_eq!(harness.proxy_controls.post_count(), 2);
    assert!(
        skewed_api.clock_offset_secs() >= 150,
        "client must record positive server time offset, got {}",
        skewed_api.clock_offset_secs()
    );

    // Case B: Persistent 401 DPOP_CLOCK_SKEW_EXCEEDED -> client retries at most ONCE (2 POSTs).
    harness.proxy_controls.reset_counts();
    harness
        .proxy_controls
        .force_post_clock_skew_401
        .store(true, Ordering::SeqCst);
    let (skewed_api_2, token_2, _reg_2) = harness.api_client_for_user(
        &alice,
        &harness.proxy_url,
        Some(harness.skewed_cli_clock(-180)),
    );
    let err = skewed_api_2
        .acquire_document_edit_lease(&token_2, &core_ws, &core_res, None)
        .await
        .unwrap_err();
    harness
        .proxy_controls
        .force_post_clock_skew_401
        .store(false, Ordering::SeqCst);
    assert_eq!(err.http_status(), Some(401));
    assert!(err.has_error_code("DPOP_CLOCK_SKEW_EXCEEDED"));
    assert_eq!(
        harness.proxy_controls.post_count(),
        2,
        "clock-skew retry must execute at most once (initial + 1 retry)"
    );
}

/// T2-F09-04: Contended `VeilApiClient::acquire_document_edit_lease` returns `Ok(acquired: false,
/// is_self: false, lease_token: None, holder_user_id: alice)`.
#[tokio::test]
async fn t2_f09_04_veil_api_client_contended_acquire_returns_advisory_non_holder_dto() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f0904",
            "alice.t2f0904@veil.test",
            "AliceLeasePw!2904",
            "dev_alice_t2f0904",
            "AliceVault!2904",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t2f0904",
            "bob.t2f0904@veil.test",
            "BobLeasePw!2904",
            "dev_bob_t2f0904",
            "BobVault!2904",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F09-04 Contended")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/Contend.md", "doc")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    let (alice_api, alice_token, _reg_a) =
        harness.api_client_for_user(&alice, &harness.server_url, None);
    let a_resp = alice_api
        .acquire_document_edit_lease(&alice_token, &core_ws, &core_res, None)
        .await
        .unwrap();
    assert!(a_resp.acquired);
    assert!(a_resp.lease_token.is_some());

    let (bob_api, bob_token, _reg_b) = harness.api_client_for_user(&bob, &harness.server_url, None);
    let b_resp = bob_api
        .acquire_document_edit_lease(&bob_token, &core_ws, &core_res, None)
        .await
        .unwrap();
    assert!(!b_resp.acquired);
    assert!(!b_resp.is_self);
    assert!(b_resp.lease_token.is_none());
    assert_eq!(b_resp.holder_user_id, alice.user_id);
}

/// T2-F09-05: Query parameters (`?force=true`, `?limit=25`) canonicalize cleanly for `DPoP`
/// without spurious `401 DPOP_PROOF_INVALID`, and empty/malformed IDs fail closed at boundary.
#[tokio::test]
async fn t2_f09_05_veil_api_client_dpop_query_canonicalization_and_id_validation() {
    assert!(WorkspaceId::new("").is_err());
    assert!(WorkspaceId::new("   ").is_err());
    assert!(WorkspaceId::new("../escape").is_err());
    assert!(ResourceId::new("").is_err());
    assert!(ResourceId::new("   ").is_err());
    assert!(ResourceId::new("res/with/slash").is_err());

    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t2f0905",
            "owner.t2f0905@veil.test",
            "OwnerLeasePw!2905",
            "dev_owner_t2f0905",
            "OwnerVault!2905",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t2f0905",
            "bob.t2f0905@veil.test",
            "BobLeasePw!2905",
            "dev_bob_t2f0905",
            "BobVault!2905",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &owner, "F09-05 Query Canon")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;
    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/QueryCanon.md", "canon")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    let (bob_api, bob_token, _reg_b) = harness.api_client_for_user(&bob, &harness.proxy_url, None);
    let _ = bob_api
        .acquire_document_edit_lease(&bob_token, &core_ws, &core_res, None)
        .await
        .unwrap();

    let (owner_api, owner_token, _reg_o) =
        harness.api_client_for_user(&owner, &harness.proxy_url, None);
    let listed = owner_api
        .list_workspace_edit_leases(&owner_token, &core_ws, Some(25))
        .await
        .unwrap();
    assert_eq!(listed.leases.len(), 1);
    assert!(!listed.truncated);

    let step_up = harness
        .step_up_token_for_api(&owner_api, &owner_token, &owner.totp_secret)
        .await;
    let forced = owner_api
        .release_document_edit_lease(&owner_token, Some(&step_up), &core_ws, &core_res, true)
        .await
        .unwrap();
    assert!(forced.released);
    assert!(forced.forced);

    let wire = harness.proxy_controls.captured_wire_snapshot();
    assert!(wire.iter().any(|r| r.path_and_query.contains("limit=25")));
    assert!(wire.iter().any(|r| r.path_and_query.contains("force=true")));
}

/// T2-F10-01: All 3 edit-lease IPC request DTOs reject unknown fields (`#[serde(deny_unknown_fields)]`).
#[test]
fn t2_f10_01_ipc_request_dtos_reject_unknown_fields() {
    let acq_err = serde_json::from_value::<AcquireDocumentEditLeaseRequest>(json!({
        "workspace_id": "ws_123",
        "resource_id": "res_123",
        "ttl_secs": 120,
        "extra_field": 1
    }))
    .unwrap_err();
    assert!(
        acq_err.to_string().contains("unknown field"),
        "expected unknown field error, got: {acq_err}"
    );

    let rel_err = serde_json::from_value::<ReleaseDocumentEditLeaseRequest>(json!({
        "workspace_id": "ws_123",
        "resource_id": "res_123",
        "force": false,
        "extra_field": 1
    }))
    .unwrap_err();
    assert!(
        rel_err.to_string().contains("unknown field"),
        "expected unknown field error, got: {rel_err}"
    );

    let list_err = serde_json::from_value::<ListWorkspaceEditLeasesRequest>(json!({
        "workspace_id": "ws_123",
        "limit": 10,
        "extra_field": 1
    }))
    .unwrap_err();
    assert!(
        list_err.to_string().contains("unknown field"),
        "expected unknown field error, got: {list_err}"
    );
}

/// T2-F10-02: All 3 IPC commands reject mismatched `expected_session_id` with `session_locked`
/// and send ZERO HTTP requests to `veil-server`.
#[tokio::test]
async fn t2_f10_02_ipc_commands_reject_mismatched_expected_session_id_with_zero_network_calls() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1002",
            "alice.t2f1002@veil.test",
            "AliceLeasePw!2102",
            "dev_alice_t2f1002",
            "AliceVault!2102",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-02 Session Pin")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let real_sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Pin.md", "pin")
        .await;

    let wrong_sid = Uuid::new_v4();
    assert_ne!(wrong_sid, real_sid);
    harness.proxy_controls.reset_counts();

    let e1 = acquire_document_edit_lease_inner(
        &stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e1.ipc_code(), "session_locked");

    let e2 = release_document_edit_lease_inner(
        &stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: false,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e2.ipc_code(), "session_locked");

    let e3 = list_workspace_edit_leases_inner(
        &stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e3.ipc_code(), "session_locked");

    assert!(
        harness.proxy_controls.captured_wire_snapshot().is_empty(),
        "mismatched expected_session_id must fail before any HTTP call"
    );
}

/// T2-F10-03: Display-protection failure BEFORE and MID-`.await` fails closed with
/// `security_policy_violation` across all 3 IPC commands.
#[tokio::test]
async fn t2_f10_03_ipc_commands_enforce_display_protection_before_and_mid_await() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1003",
            "alice.t2f1003@veil.test",
            "AliceLeasePw!2103",
            "dev_alice_t2f1003",
            "AliceVault!2103",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-03 Display Prot")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Disp.md", "disp")
        .await;

    let (protector, dp_mgr) = Story194DesktopHarness::attach_mock_display_protection(&stack.state);

    // (a) Unhealthy BEFORE invoking all 3 IPC commands.
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    harness.proxy_controls.reset_counts();

    let pre_acq = acquire_document_edit_lease_inner(
        &stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(pre_acq.ipc_code(), "security_policy_violation");

    let pre_rel = release_document_edit_lease_inner(
        &stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: false,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(pre_rel.ipc_code(), "security_policy_violation");

    let pre_list = list_workspace_edit_leases_inner(
        &stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(pre_list.ipc_code(), "security_policy_violation");
    assert!(harness.proxy_controls.captured_wire_snapshot().is_empty());

    // (b) Healthy before, tripped unhealthy MID-.await for all 3 commands.
    // b1: acquire_document_edit_lease
    Story194DesktopHarness::restore_display_protection_healthy(&protector, &dp_mgr);
    let (entered_p, release_p) = harness.proxy_controls.arm_post_pause_gate();
    let state_clone = Arc::clone(&stack.state);
    let ws_c = ws_id.clone();
    let res_c = res_id.clone();
    let acq_task = tokio::spawn(async move {
        acquire_document_edit_lease_inner(
            &state_clone,
            AcquireDocumentEditLeaseRequest {
                workspace_id: ws_c,
                resource_id: res_c,
                ttl_secs: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    entered_p.notified().await;
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    release_p.notify_one();
    let mid_acq = acq_task.await.unwrap().unwrap_err();
    assert_eq!(mid_acq.ipc_code(), "security_policy_violation");

    // b2: release_document_edit_lease
    Story194DesktopHarness::restore_display_protection_healthy(&protector, &dp_mgr);
    let (entered_d, release_d) = harness.proxy_controls.arm_delete_pause_gate();
    let state_clone = Arc::clone(&stack.state);
    let ws_c = ws_id.clone();
    let res_c = res_id.clone();
    let rel_task = tokio::spawn(async move {
        release_document_edit_lease_inner(
            &state_clone,
            ReleaseDocumentEditLeaseRequest {
                workspace_id: ws_c,
                resource_id: res_c,
                force: false,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    entered_d.notified().await;
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    release_d.notify_one();
    let mid_rel = rel_task.await.unwrap().unwrap_err();
    assert_eq!(mid_rel.ipc_code(), "security_policy_violation");

    // b3: list_workspace_edit_leases
    Story194DesktopHarness::restore_display_protection_healthy(&protector, &dp_mgr);
    let (entered_l, release_l) = harness.proxy_controls.arm_list_pause_gate();
    let state_clone = Arc::clone(&stack.state);
    let ws_c = ws_id.clone();
    let list_task = tokio::spawn(async move {
        list_workspace_edit_leases_inner(
            &state_clone,
            ListWorkspaceEditLeasesRequest {
                workspace_id: ws_c,
                limit: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    entered_l.notified().await;
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    release_l.notify_one();
    let mid_list = list_task.await.unwrap().unwrap_err();
    assert_eq!(mid_list.ipc_code(), "security_policy_violation");
}

/// T2-F10-04: Locking session MID-`.await` fails closed via `ContinuityGuard` (`session_locked`)
/// across all 3 IPC commands and starts ZERO background heartbeats.
#[tokio::test]
async fn t2_f10_04_ipc_commands_enforce_continuity_guard_when_locked_mid_await() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1004",
            "alice.t2f1004@veil.test",
            "AliceLeasePw!2104",
            "dev_alice_t2f1004",
            "AliceVault!2104",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F10-04 Mid-Await Lock")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid1 = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/ContLock.md", "lock")
        .await;

    // 1. acquire_document_edit_lease paused -> lock_session -> session_locked
    let (entered_p, release_p) = harness.proxy_controls.arm_post_pause_gate();
    let st1 = Arc::clone(&stack.state);
    let ws1 = ws_id.clone();
    let res1 = res_id.clone();
    let acq_task = tokio::spawn(async move {
        acquire_document_edit_lease_inner(
            &st1,
            AcquireDocumentEditLeaseRequest {
                workspace_id: ws1,
                resource_id: res1,
                ttl_secs: None,
                expected_session_id: Some(sid1),
            },
        )
        .await
    });
    entered_p.notified().await;
    let _ = stack.state.lock_session();
    release_p.notify_one();
    let err1 = acq_task.await.unwrap().unwrap_err();
    assert_eq!(err1.ipc_code(), "session_locked");
    assert_eq!(
        stack.state.session_state().status,
        SessionLifecycleStatus::Locked
    );
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);

    // 2. release_document_edit_lease paused -> lock_session -> session_locked
    let sid2 = harness.login_and_unlock(&stack.state, &alice).await;
    let (entered_d, release_d) = harness.proxy_controls.arm_delete_pause_gate();
    let st2 = Arc::clone(&stack.state);
    let ws2 = ws_id.clone();
    let res2 = res_id.clone();
    let rel_task = tokio::spawn(async move {
        release_document_edit_lease_inner(
            &st2,
            ReleaseDocumentEditLeaseRequest {
                workspace_id: ws2,
                resource_id: res2,
                force: false,
                expected_session_id: Some(sid2),
            },
        )
        .await
    });
    entered_d.notified().await;
    let _ = stack.state.lock_session();
    release_d.notify_one();
    let err2 = rel_task.await.unwrap().unwrap_err();
    assert_eq!(err2.ipc_code(), "session_locked");
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);

    // 3. list_workspace_edit_leases paused -> lock_session -> session_locked
    let sid3 = harness.login_and_unlock(&stack.state, &alice).await;
    let (entered_l, release_l) = harness.proxy_controls.arm_list_pause_gate();
    let st3 = Arc::clone(&stack.state);
    let ws3 = ws_id.clone();
    let list_task = tokio::spawn(async move {
        list_workspace_edit_leases_inner(
            &st3,
            ListWorkspaceEditLeasesRequest {
                workspace_id: ws3,
                limit: None,
                expected_session_id: Some(sid3),
            },
        )
        .await
    });
    entered_l.notified().await;
    let _ = stack.state.lock_session();
    release_l.notify_one();
    let err3 = list_task.await.unwrap().unwrap_err();
    assert_eq!(err3.ipc_code(), "session_locked");
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
}

/// T2-F10-05: Workspace `admin` WITHOUT active step-up token calling
/// `release_document_edit_lease_inner(force: true)` fails closed (`totp_required`) and leaves lease intact.
#[tokio::test]
async fn t2_f10_05_ipc_admin_force_release_without_step_up_fails_closed() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t2f1005",
            "owner.t2f1005@veil.test",
            "OwnerLeasePw!2105",
            "dev_owner_t2f1005",
            "OwnerVault!2105",
        )
        .await;
    let ws_admin = harness
        .provision_user(
            "wsadmin_t2f1005",
            "wsadmin.t2f1005@veil.test",
            "WsAdminLeasePw!2105",
            "dev_wsadmin_t2f1005",
            "WsAdminVault!2105",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t2f1005",
            "alice.t2f1005@veil.test",
            "AliceLeasePw!2105",
            "dev_alice_t2f1005",
            "AliceVault!2105",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &owner, "F10-05 No StepUp")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &ws_admin, "admin")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;

    let owner_stack = harness.build_desktop_stack(&owner.config_dir, true, Duration::from_secs(45));
    let _owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/NoStepUp.md", "doc")
        .await;

    // Log in ws_admin first, then advance past the 300s login step-up TTL while remaining
    // well inside the 3600s access session TTL so ws_admin is authenticated WITHOUT active step-up.
    let ws_admin_stack =
        harness.build_desktop_stack(&ws_admin.config_dir, true, Duration::from_secs(45));
    let ws_admin_sid = harness
        .login_and_unlock(&ws_admin_stack.state, &ws_admin)
        .await;
    harness.clock.advance_secs(305);

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _ = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();

    // ws_admin has NO fresh step-up token -> force=true MUST fail closed with totp_required!
    let err = release_document_edit_lease_inner(
        &ws_admin_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(ws_admin_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.ipc_code(), "totp_required");

    let lease_after = harness.server_get_lease(&alice, &ws_id, &res_id).await;
    assert!(lease_after.active);
    assert_eq!(lease_after.lease.unwrap().holder_user_id, alice.user_id);
}

/// T2-F11-01: Opening an editable document degrades non-blockingly (`edit_lease: None`) under
/// (a) HTTP `503`, (b) real TCP connection reset, and (c) timeout exceeding `OPEN_EDIT_LEASE_TIMEOUT`.
#[tokio::test]
async fn t2_f11_01_open_degrades_non_blockingly_on_503_connection_reset_and_timeout() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1101",
            "alice.t2f1101@veil.test",
            "AliceLeasePw!2111",
            "dev_alice_t2f1101",
            "AliceVault!2111",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-01 Degrade")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Degrade.md", "degrade")
        .await;

    // (a) HTTP 503 on POST .../edit-lease
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(true, Ordering::SeqCst);
    let open_503 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(false, Ordering::SeqCst);
    assert_eq!(open_503.access_mode, CapabilityAccessMode::Editable);
    assert!(open_503.edit_lease.is_none());
    let _ = stack
        .state
        .close_document_session(open_503.document_session_id);

    // (b) Real TCP connection reset on POST .../edit-lease
    let reset_hits = Arc::new(AtomicUsize::new(0));
    let (reset_url, reset_handle) =
        spawn_post_edit_lease_reset_proxy(harness.server_addr, Arc::clone(&reset_hits)).await;
    let reset_stack =
        harness.build_desktop_stack_with_url(&alice.config_dir, reset_url, Duration::from_secs(45));
    let _reset_sid = harness.login_and_unlock(&reset_stack.state, &alice).await;
    let open_reset = reset_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(
        reset_hits.load(Ordering::SeqCst) >= 1,
        "reset proxy must have intercepted POST .../edit-lease"
    );
    assert_eq!(open_reset.access_mode, CapabilityAccessMode::Editable);
    assert!(open_reset.edit_lease.is_none());
    let _ = reset_stack
        .state
        .close_document_session(open_reset.document_session_id);
    reset_handle.abort();

    // (c) Request timeout (> OPEN_EDIT_LEASE_TIMEOUT = 3s) on POST .../edit-lease
    harness
        .proxy_controls
        .delay_post_edit_lease_ms
        .store(3_400, Ordering::SeqCst);
    let started = Instant::now();
    let open_timeout = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let elapsed = started.elapsed();
    harness
        .proxy_controls
        .delay_post_edit_lease_ms
        .store(0, Ordering::SeqCst);
    assert_eq!(open_timeout.access_mode, CapabilityAccessMode::Editable);
    assert!(open_timeout.edit_lease.is_none());
    assert!(
        elapsed < Duration::from_millis(4_500),
        "timeout fallback must stay bounded by OPEN_EDIT_LEASE_TIMEOUT, elapsed={elapsed:?}"
    );
    let _ = stack
        .state
        .close_document_session(open_timeout.document_session_id);
}

/// T2-F11-02: Stale heartbeat generation (`gen=1`) or prior session tick never deletes or
/// overwrites a reopened tab's (`gen=2`) active lease.
#[tokio::test]
async fn t2_f11_02_stale_heartbeat_generation_never_corrupts_reopened_tab_lease() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1102",
            "alice.t2f1102@veil.test",
            "AliceLeasePw!2112",
            "dev_alice_t2f1102",
            "AliceVault!2112",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-02 Generation Guard")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(70));
    let _sid1 = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/GenGuard.md", "gen")
        .await;

    // Open gen=1
    let gen1 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(gen1.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);

    // Pause gen=1's heartbeat renewal POST mid-flight.
    let (entered_hb1, release_hb1) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb1.notified().await;

    // Close gen=1 while its heartbeat is mid-flight, wait for its DELETE to settle, then reopen gen=2.
    let _ = stack.state.close_document_session(gen1.document_session_id);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .wait_for_lease_released(&alice, &ws_id, &res_id)
            .await
    );

    let gen2 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(gen2.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);

    // Release stale gen=1 HTTP response now; gen=2 must remain alive and active!
    release_hb1.notify_one();
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);
    let active = harness.server_get_lease(&alice, &ws_id, &res_id).await;
    assert!(active.active);
    assert_eq!(active.lease.unwrap().holder_user_id, alice.user_id);

    // Also verify session_id rotation (lock -> re-login -> open new session): old session cannot interfere.
    let _ = stack.state.lock_session();
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    let _sid2 = harness.login_and_unlock(&stack.state, &alice).await;
    let gen3 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(gen3.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);
}

/// T2-F11-03: Under a `10s` hung `DELETE .../edit-lease`, ALL 9 teardown paths cancel heartbeats
/// synchronously, trigger RAM purge without waiting on the `10s` server stall, and leave zero
/// plaintext fragments on disk.
#[tokio::test]
async fn t2_f11_03_all_nine_teardown_paths_never_block_on_hung_delete_and_leave_zero_plaintext() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1103",
            "alice.t2f1103@veil.test",
            "AliceLeasePw!2113",
            "dev_alice_t2f1103",
            "AliceVault!2113",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-03 Nine Teardowns")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let _sid0 = harness.login_and_unlock(&stack.state, &alice).await;

    let plaintext_sentinel = "TEARDOWN_ZERO_DISK_PLAINTEXT_SENTINEL_194";
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/HungDelete.md", plaintext_sentinel)
        .await;

    let session_purge_hits = Arc::new(AtomicUsize::new(0));
    let sp_clone = Arc::clone(&session_purge_hits);
    let _sp_hook = stack
        .state
        .session_purge_registry()
        .register_hook(move |_| {
            sp_clone.fetch_add(1, Ordering::SeqCst);
        });
    let doc_close_hits = Arc::new(AtomicUsize::new(0));
    let dc_clone = Arc::clone(&doc_close_hits);
    stack.state.register_document_close_hook(move |_| {
        dc_clone.fetch_add(1, Ordering::SeqCst);
        1
    });

    // Stall all DELETE .../edit-lease responses for 10 seconds!
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(10_000, Ordering::SeqCst);

    let open_editable = || async {
        stack
            .state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap()
    };

    // 1. tab_close
    let d1 = open_editable().await;
    let dc_before = doc_close_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.close_document_session(d1.document_session_id);
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(doc_close_hits.load(Ordering::SeqCst) > dc_before);

    // 2a. lock_session (immediate sync purge)
    let _d2 = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.lock_session();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 2b. lock_session_with_bounded_draft_flush (bounded by 1.5s cap, well below 10s stall)
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let _d2b = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = lock_session_with_bounded_draft_flush(&stack.state, &stack.editor, &stack.lok).await;
    assert!(t0.elapsed() < Duration::from_millis(2_400));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 3. logout (RAM purge runs synchronously before logout HTTP call; server cascades atomically)
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let _d3 = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.logout().await.unwrap();
    assert!(t0.elapsed() < Duration::from_millis(1_000));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 5. display_protection_block
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let (protector, dp_mgr) = Story194DesktopHarness::attach_mock_display_protection(&stack.state);
    let _d5 = open_editable().await;
    let dc_before = doc_close_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    handle_display_protection_loss(&stack.state, &dp_mgr, |_, _| {});
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(doc_close_hits.load(Ordering::SeqCst) > dc_before);
    Story194DesktopHarness::restore_display_protection_healthy(&protector, &dp_mgr);

    // 6a. window_close (sync purge_all_for_window_close)
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let _d6a = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.purge_all_for_window_close();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 6b. window_close with bounded lease release (750ms cap, well below 10s stall)
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let _d6b = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack
        .state
        .purge_all_for_window_close_with_lease_release()
        .await;
    assert!(t0.elapsed() < Duration::from_millis(1_300));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 7. app_exit
    let _sid = harness.login_and_unlock(&stack.state, &alice).await;
    let _d7 = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.purge_all_for_app_exit();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 8. workspace_switch
    let sid8 = harness.login_and_unlock(&stack.state, &alice).await;
    let _d8 = open_editable().await;
    let dc_before = doc_close_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack
        .state
        .purge_documents_for_workspace_switch_for_session(sid8);
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(doc_close_hits.load(Ordering::SeqCst) > dc_before);

    // 9. idle_timeout (expired session via TestClock + session_state())
    let _d9 = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    harness.clock.advance_secs(3700);
    let t0 = Instant::now();
    let expired_state = stack.state.session_state();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(expired_state.status, SessionLifecycleStatus::Locked);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // 4. self_device_revoked (tested last since it permanently revokes alice's device)
    let sid4 = harness.login_and_unlock(&stack.state, &alice).await;
    harness.step_up(&stack.state, &alice).await;
    let _d4 = open_editable().await;
    let sp_before = session_purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = revoke_account_device_inner(
        &stack.state,
        RevokeAccountDeviceRequest {
            device_id: alice.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(sid4),
        },
    )
    .await
    .unwrap();
    assert!(t0.elapsed() < Duration::from_millis(1_000));
    assert_eq!(
        stack.state.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(session_purge_hits.load(Ordering::SeqCst) > sp_before);

    // Zero plaintext fragments on disk across sync_root and config_dir.
    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &[plaintext_sentinel]);
    assert_zero_plaintext_fragments_on_disk(&alice.config_dir, &[plaintext_sentinel]);
}

/// T2-F11-04: When `owner` force-releases `alice`'s lease and `bob` acquires it, `alice`'s next
/// heartbeat observes `acquired: false`, halts cleanly, sends zero further POSTs, and leaves `bob`'s lease intact.
#[tokio::test]
async fn t2_f11_04_heartbeat_halts_cleanly_after_force_release_and_takeover() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t2f1104",
            "owner.t2f1104@veil.test",
            "OwnerLeasePw!2114",
            "dev_owner_t2f1104",
            "OwnerVault!2114",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t2f1104",
            "alice.t2f1104@veil.test",
            "AliceLeasePw!2114",
            "dev_alice_t2f1104",
            "AliceVault!2114",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t2f1104",
            "bob.t2f1104@veil.test",
            "BobLeasePw!2114",
            "dev_bob_t2f1104",
            "BobVault!2114",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &owner, "F11-04 Takeover")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;

    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/Takeover.md", "doc")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(75));
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let open_a = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(open_a.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Pre-login Bob and pause Alice's heartbeat POST at proxy for 100% deterministic handoff.
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;
    harness.step_up(&owner_stack.state, &owner).await;

    harness.proxy_controls.reset_counts();
    let (entered_hb, release_hb) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb.notified().await;

    // Owner force-releases and Bob acquires via direct server_url while Alice's tick is paused.
    let forced = release_document_edit_lease_inner(
        &owner_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(owner_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released && forced.forced);

    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired);

    // Release Alice's paused tick -> server returns acquired: false -> heartbeat self-terminates.
    release_hb.notify_one();
    for _ in 0..30 {
        if alice_stack.state.active_edit_lease_heartbeat_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    let posts_after_stop = harness.proxy_controls.post_count();
    assert!(posts_after_stop >= 1);

    // Confirm ZERO further POSTs across 2 additional intervals and Bob still holds lease.
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(harness.proxy_controls.post_count(), posts_after_stop);
    let bob_lease = harness.server_get_lease(&bob, &ws_id, &res_id).await;
    assert!(bob_lease.active);
    assert_eq!(bob_lease.lease.unwrap().holder_user_id, bob.user_id);
}

/// T2-F11-05: Read-only opens across `.md`, `.txt`, and `.docx` refuse all mutations/saves
/// with `capability_denied` and `SpyStorageBackend` records ZERO writes/deletes.
#[tokio::test]
async fn t2_f11_05_read_only_md_txt_docx_refuse_all_writes_with_zero_storage_mutations() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2f1105",
            "alice.t2f1105@veil.test",
            "AliceLeasePw!2115",
            "dev_alice_t2f1105",
            "AliceVault!2115",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "F11-05 ReadOnly Spy")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;

    let md_res = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Ro.md", "# Read Only MD")
        .await;
    let txt_res = harness
        .create_txt_doc(&stack, &alice, &ws_id, "/", "Ro.txt", "Read Only TXT")
        .await;
    let docx_res = harness
        .create_office_doc(
            &stack,
            &alice,
            &ws_id,
            "/",
            "RoDoc",
            OfficeDocumentFormat::Docx,
        )
        .await;

    stack.spy_storage.reset_counts();
    harness.proxy_controls.reset_counts();

    // 1. .md read-only
    let ro_md = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: true,
                read_only: true,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(ro_md.document.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(ro_md.document.edit_lease.is_none());
    Story194DesktopHarness::assert_read_only_text_refusals(
        &stack,
        ro_md.document.document_session_id,
        sid,
        &ws_id,
        &md_res,
    )
    .await;

    // 2. .txt read-only
    let ro_txt = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: true,
                read_only: true,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(ro_txt.document.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(ro_txt.document.edit_lease.is_none());
    Story194DesktopHarness::assert_read_only_text_refusals(
        &stack,
        ro_txt.document.document_session_id,
        sid,
        &ws_id,
        &txt_res,
    )
    .await;

    // 3. .docx read-only via LOK InProcessMockPipe
    let ro_docx = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: true,
                read_only: true,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(ro_docx.document.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(ro_docx.document.edit_lease.is_none());
    Story194DesktopHarness::assert_read_only_lok_refusals(
        &stack,
        ro_docx.document.document_session_id,
        sid,
    )
    .await;

    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(stack.spy_storage.put_count(), 0);
    assert_eq!(stack.spy_storage.delete_count(), 0);
}

// ===========================================================================
// TIER 3 — CROSS-FEATURE COMBINATIONS (Desktop/CLI: 9 Test Cases)
// ===========================================================================

/// T3-06 (Rust half): `bob` holds leases on all 5 formats (`.md`, `.txt`, `.docx`, `.xlsx`, `.pptx`);
/// `alice` opens all 5 with `read_only: true, skip_edit_lease: true` via Markdown/Basic and LOK
/// (`InProcessMockPipe`) -> 0 lease POSTs, write refusal on all 5, 0 storage writes.
#[tokio::test]
async fn t3_06_all_five_formats_read_only_skip_lease_refuse_writes_with_zero_storage_mutations() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t306",
            "alice.t306@veil.test",
            "AliceLeasePw!306",
            "dev_alice_t306",
            "AliceVault!306",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t306",
            "bob.t306@veil.test",
            "BobLeasePw!306",
            "dev_bob_t306",
            "BobVault!306",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "T3-06 Five Formats")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let md_res = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/T306.md", "# T306 MD")
        .await;
    let txt_res = harness
        .create_txt_doc(&alice_stack, &alice, &ws_id, "/", "T306.txt", "T306 TXT")
        .await;
    let docx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            "/",
            "T306Doc",
            OfficeDocumentFormat::Docx,
        )
        .await;
    let xlsx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            "/",
            "T306Sheet",
            OfficeDocumentFormat::Xlsx,
        )
        .await;
    let pptx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            "/",
            "T306Deck",
            OfficeDocumentFormat::Pptx,
        )
        .await;

    // Bob acquires active leases on all 5 documents (using direct server_url so proxy only sees Alice).
    for res_id in [&md_res, &txt_res, &docx_res, &xlsx_res, &pptx_res] {
        let acq = acquire_document_edit_lease_inner(
            &bob_stack.state,
            AcquireDocumentEditLeaseRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                ttl_secs: None,
                expected_session_id: Some(bob_sid),
            },
        )
        .await
        .unwrap();
        assert!(acq.acquired);
    }

    alice_stack.spy_storage.reset_counts();
    harness.proxy_controls.reset_counts();

    // Alice opens .md and .txt in Read-Only mode via EditorIoService
    for res_id in [&md_res, &txt_res] {
        let open = alice_stack
            .editor_io
            .open_editable_document(
                &alice_stack.state,
                &alice_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.clone(),
                    resource_id: res_id.clone(),
                    device_id: Some(alice.device_id.clone()),
                    passphrase: None,
                    expected_session_id: Some(alice_sid),
                    close_previous_editor_sessions: true,
                    read_only: true,
                    skip_edit_lease: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(open.document.access_mode, CapabilityAccessMode::ViewOnly);
        assert!(open.document.edit_lease.is_none());
        Story194DesktopHarness::assert_read_only_text_refusals(
            &alice_stack,
            open.document.document_session_id,
            alice_sid,
            &ws_id,
            res_id,
        )
        .await;
    }

    // Alice opens .docx, .xlsx, and .pptx in Read-Only mode via LokBridgeManager (InProcessMockPipe)
    for res_id in [&docx_res, &xlsx_res, &pptx_res] {
        let open = alice_stack
            .lok
            .open_document(
                &alice_stack.state,
                &alice_stack.editor_io,
                &NoopLokEventSink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id.clone()),
                    resource_id: Some(res_id.clone()),
                    device_id: Some(alice.device_id.clone()),
                    passphrase: None,
                    expected_session_id: Some(alice_sid),
                    close_previous_sessions: true,
                    read_only: true,
                    skip_edit_lease: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(open.document.access_mode, CapabilityAccessMode::ViewOnly);
        assert!(open.document.edit_lease.is_none());
        Story194DesktopHarness::assert_read_only_lok_refusals(
            &alice_stack,
            open.document.document_session_id,
            alice_sid,
        )
        .await;
    }

    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(alice_stack.spy_storage.put_count(), 0);
    assert_eq!(alice_stack.spy_storage.delete_count(), 0);

    // Bob's leases on all 5 resources remain completely undisturbed.
    for res_id in [&md_res, &txt_res, &docx_res, &xlsx_res, &pptx_res] {
        let status = harness.server_get_lease(&bob, &ws_id, res_id).await;
        assert!(status.active);
        assert_eq!(status.lease.unwrap().holder_user_id, bob.user_id);
    }
}

/// T3-09 (Rust+Server): Workspace `admin` invokes `release_document_edit_lease_inner(force: true)`
/// with pinned `expected_session_id` + fresh step-up -> server force-releases & audit chain verifies.
#[tokio::test]
async fn t3_09_admin_force_release_with_step_up_and_verified_opaque_audit_chain() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t309",
            "owner.t309@veil.test",
            "OwnerLeasePw!309",
            "dev_owner_t309",
            "OwnerVault!309",
        )
        .await;
    let ws_admin = harness
        .provision_user(
            "wsadmin_t309",
            "wsadmin.t309@veil.test",
            "WsAdminLeasePw!309",
            "dev_wsadmin_t309",
            "WsAdminVault!309",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t309",
            "alice.t309@veil.test",
            "AliceLeasePw!309",
            "dev_alice_t309",
            "AliceVault!309",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &owner, "T3-09 Admin Force")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &ws_admin, "admin")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;

    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let secret_filename = "Confidential_MNA_Draft_T309.md";
    let res_id = harness
        .create_markdown_doc(
            &owner_stack,
            &owner,
            &ws_id,
            &format!("/{secret_filename}"),
            "SECRET_MNA_CONTENT_T309",
        )
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let acq = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(acq.acquired);

    let admin_stack =
        harness.build_desktop_stack(&ws_admin.config_dir, true, Duration::from_secs(45));
    let admin_sid = harness
        .login_and_unlock(&admin_stack.state, &ws_admin)
        .await;
    harness.step_up(&admin_stack.state, &ws_admin).await;

    let forced = release_document_edit_lease_inner(
        &admin_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(admin_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released);
    assert!(forced.forced);
    assert_eq!(
        forced.previous_holder_user_id.as_deref(),
        Some(alice.user_id.as_str())
    );

    // Verify audit chain both via AuditStore and via HTTP GET /v1/admin/audit-log.
    let audit_entries = harness.fetch_and_verify_audit_entries().await;
    let force_event = audit_entries
        .iter()
        .find(|e| e.action == "edit_lease.force_release")
        .expect("edit_lease.force_release entry present");
    assert_eq!(force_event.workspace_id.as_deref(), Some(ws_id.as_str()));
    assert_eq!(force_event.resource_id.as_deref(), Some(res_id.as_str()));
    assert_eq!(force_event.actor_user_id, ws_admin.user_id);
    assert_wire_and_audit_zero_knowledge(
        &harness.proxy_controls.captured_wire_snapshot(),
        &audit_entries,
        &[secret_filename, "SECRET_MNA_CONTENT_T309"],
    );

    // Admin can immediately open editable and acquire the freed lease.
    let reopened = admin_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(ws_admin.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let new_lease = reopened.edit_lease.expect("admin acquired lease");
    assert!(new_lease.acquired && new_lease.is_self);
    assert_eq!(new_lease.holder_user_id, ws_admin.user_id);
}

/// T3-11 (Rust): Display-protection failure BEFORE and MID-`.await`, synchronous heartbeat cancel,
/// and immediate `PurgeRegistry` / document close purge.
#[tokio::test]
async fn t3_11_display_protection_failure_before_mid_await_and_sync_purge() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t311",
            "alice.t311@veil.test",
            "AliceLeasePw!311",
            "dev_alice_t311",
            "AliceVault!311",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &alice, "T3-11 Display Loss")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let sid = harness.login_and_unlock(&stack.state, &alice).await;
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_id, "/Disp311.md", "DISP_SECRET_311")
        .await;

    let (protector, dp_mgr) = Story194DesktopHarness::attach_mock_display_protection(&stack.state);
    let doc_close_hits = Arc::new(AtomicUsize::new(0));
    let dc_clone = Arc::clone(&doc_close_hits);
    stack.state.register_document_close_hook(move |_| {
        dc_clone.fetch_add(1, Ordering::SeqCst);
        1
    });

    // Open active leased tab with running heartbeat.
    let open = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(open.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 1);

    // Pause a list_workspace_edit_leases call mid-.await and trip display protection loss.
    let (entered, release) = harness.proxy_controls.arm_list_pause_gate();
    let st_clone = Arc::clone(&stack.state);
    let ws_c = ws_id.clone();
    let list_task = tokio::spawn(async move {
        list_workspace_edit_leases_inner(
            &st_clone,
            ListWorkspaceEditLeasesRequest {
                workspace_id: ws_c,
                limit: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    entered.notified().await;

    let dc_before = doc_close_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    handle_display_protection_loss(&stack.state, &dp_mgr, |_, _| {});
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(doc_close_hits.load(Ordering::SeqCst) > dc_before);

    release.notify_one();
    let mid_err = list_task.await.unwrap().unwrap_err();
    assert_eq!(mid_err.ipc_code(), "security_policy_violation");

    // Pre-.await IPC check also fails closed while unhealthy.
    let pre_err = acquire_document_edit_lease_inner(
        &stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(pre_err.ipc_code(), "security_policy_violation");
}

/// T3-12 (Rust): Hung `10s` `DELETE .../edit-lease` teardown bounds across idle-lock, window close,
/// app exit, and workspace switch + zero plaintext on disk.
#[tokio::test]
async fn t3_12_hung_delete_teardown_bounds_across_idle_window_exit_and_workspace_switch() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t312",
            "alice.t312@veil.test",
            "AliceLeasePw!312",
            "dev_alice_t312",
            "AliceVault!312",
        )
        .await;
    let ws_1 = harness
        .create_workspace(&admin, &alice, "T3-12 Workspace 1")
        .await;
    let _ws_2 = harness
        .create_workspace(&admin, &alice, "T3-12 Workspace 2")
        .await;
    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let _sid0 = harness.login_and_unlock(&stack.state, &alice).await;

    let sentinel = "T312_HUNG_DELETE_PLAINTEXT_SENTINEL";
    let res_id = harness
        .create_markdown_doc(&stack, &alice, &ws_1, "/T312.md", sentinel)
        .await;

    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(10_000, Ordering::SeqCst);

    // 1. Workspace switch
    let sid1 = stack.state.session_state().session_id.unwrap();
    let _ = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_1.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let t0 = Instant::now();
    let _ = stack
        .state
        .purge_documents_for_workspace_switch_for_session(sid1);
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);

    // 2. Idle lock (immediate + bounded draft flush + expired clock)
    let _ = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_1.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let t0 = Instant::now();
    let _ = lock_session_with_bounded_draft_flush(&stack.state, &stack.editor, &stack.lok).await;
    assert!(t0.elapsed() < Duration::from_millis(2_400));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);

    // 3. Window close (immediate sync + bounded lease release)
    let _ = harness.login_and_unlock(&stack.state, &alice).await;
    let _ = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_1.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let t0 = Instant::now();
    let _ = stack
        .state
        .purge_all_for_window_close_with_lease_release()
        .await;
    assert!(t0.elapsed() < Duration::from_millis(1_300));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);

    // 4. App exit (immediate sync)
    let _ = harness.login_and_unlock(&stack.state, &alice).await;
    let _ = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_1.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let t0 = Instant::now();
    let _ = stack.state.purge_all_for_app_exit();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);

    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &[sentinel]);
    assert_zero_plaintext_fragments_on_disk(&alice.config_dir, &[sentinel]);
}

/// T3-13 (Rust+Server): Client-side Hub presence joins opaque `resource_id` against decrypted
/// manifest `"Acquisition_Term_Sheet.docx"` with ZERO filename leakage on wire or audit logs.
#[tokio::test]
async fn t3_13_zero_filename_leakage_when_mapping_opaque_resource_id_to_manifest() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t313",
            "alice.t313@veil.test",
            "AliceLeasePw!313",
            "dev_alice_t313",
            "AliceVault!313",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t313",
            "bob.t313@veil.test",
            "BobLeasePw!313",
            "dev_bob_t313",
            "BobVault!313",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "T3-13 Zero Knowledge")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let secret_title = "Acquisition_Term_Sheet";
    let secret_filename = "Acquisition_Term_Sheet.docx";
    let res_id = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            "/",
            secret_title,
            OfficeDocumentFormat::Docx,
        )
        .await;

    harness.proxy_controls.reset_counts();
    let acq = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(acq.acquired);

    // Bob loads decrypted manifest locally and fetches opaque workspace leases from server.
    let entries = bob_stack
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    let leases = list_workspace_edit_leases_inner(
        &bob_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    // Client-side join by opaque resource_id maps lease to "Acquisition_Term_Sheet.docx".
    let manifest_entry = entries
        .entries
        .iter()
        .find(|e| e.resource_id.as_deref() == Some(res_id.as_str()))
        .expect("decrypted manifest entry");
    assert!(manifest_entry.virtual_path.ends_with(secret_filename));
    let lease_entry = leases
        .leases
        .iter()
        .find(|l| Some(l.resource_id.as_str()) == manifest_entry.resource_id.as_deref())
        .expect("matching opaque lease");
    assert_eq!(lease_entry.holder_user_id, alice.user_id);
    assert!(!lease_entry.is_self);

    // Wire capture & server audit logs must contain ONLY opaque resource_id and ZERO filename strings.
    let wire = harness.proxy_controls.captured_wire_snapshot();
    assert!(!wire.is_empty());
    let audit = harness.fetch_and_verify_audit_entries().await;
    assert_wire_and_audit_zero_knowledge(&wire, &audit, &[secret_title, secret_filename]);
}

/// T3-14: `VeilApiClient` with `-120s` clock skew executes `DELETE ...?force=true` with `X-Veil-Step-Up`
/// and `GET ...?limit=50`, plus bounded-read verification against oversized mock listener.
#[tokio::test]
async fn t3_14_veil_api_client_minus_120s_skew_retry_with_force_step_up_limit_and_bounded_reads() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t314",
            "owner.t314@veil.test",
            "OwnerLeasePw!314",
            "dev_owner_t314",
            "OwnerVault!314",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t314",
            "bob.t314@veil.test",
            "BobLeasePw!314",
            "dev_bob_t314",
            "BobVault!314",
        )
        .await;
    let ws_id = harness
        .create_workspace(&admin, &owner, "T3-14 Skew Force Limit")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;
    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/Skew314.md", "skew314")
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();

    // Bob acquires lease cleanly.
    let (bob_api, bob_token, _reg_b) = harness.api_client_for_user(&bob, &harness.server_url, None);
    let _ = bob_api
        .acquire_document_edit_lease(&bob_token, &core_ws, &core_res, None)
        .await
        .unwrap();

    // 1. Fresh -120s skewed client calls GET ...?limit=50 -> retries once and succeeds.
    harness.proxy_controls.reset_counts();
    let (skewed_list_api, owner_token_1, _reg_1) = harness.api_client_for_user(
        &owner,
        &harness.proxy_url,
        Some(harness.skewed_cli_clock(-120)),
    );
    let listed = skewed_list_api
        .list_workspace_edit_leases(&owner_token_1, &core_ws, Some(50))
        .await
        .unwrap();
    assert_eq!(listed.leases.len(), 1);
    assert!(!listed.truncated);
    assert_eq!(
        harness
            .proxy_controls
            .get_workspace_leases_count
            .load(Ordering::SeqCst),
        2
    );

    // 2. Fresh -120s skewed client obtains step-up and calls DELETE ...?force=true with X-Veil-Step-Up.
    let (fresh_api, owner_token_step, _reg_s) =
        harness.api_client_for_user(&owner, &harness.server_url, None);
    let step_up = harness
        .step_up_token_for_api(&fresh_api, &owner_token_step, &owner.totp_secret)
        .await;

    harness.proxy_controls.reset_counts();
    let (skewed_del_api, owner_token_2, _reg_2) = harness.api_client_for_user(
        &owner,
        &harness.proxy_url,
        Some(harness.skewed_cli_clock(-120)),
    );
    let forced = skewed_del_api
        .release_document_edit_lease(&owner_token_2, Some(&step_up), &core_ws, &core_res, true)
        .await
        .unwrap();
    assert!(forced.released);
    assert!(forced.forced);
    assert_eq!(harness.proxy_controls.delete_count(), 2);

    // 3. Oversized > 4 MiB response still fails closed on bounded read.
    let (big_url, big_handle) =
        spawn_oversized_response_server("200 OK", MAX_API_JSON_RESPONSE_BYTES + 128).await;
    let (big_api, big_tok, _reg_big) =
        harness.api_client_for_user(&owner, &big_url, Some(harness.skewed_cli_clock(-120)));
    let big_err = big_api
        .list_workspace_edit_leases(&big_tok, &core_ws, Some(50))
        .await
        .unwrap_err();
    assert!(matches!(big_err, CliError::Transport(_)));
    big_handle.abort();
}

/// T3-16 (Rust+Server): Device revocation mid-edit -> server cascade frees lease immediately,
/// revoked client receives `DPOP_DEVICE_REVOKED`, heartbeat stops, and RAM purges cleanly.
#[tokio::test]
async fn t3_16_device_revocation_mid_edit_cascades_lease_stops_heartbeat_and_purges_ram() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice_dev1 = harness
        .provision_user(
            "alice_d1_t316",
            "alice.t316@veil.test",
            "AliceLeasePw!316",
            "dev_alice_1_t316",
            "AliceVault1!316",
        )
        .await;
    let alice_dev2 = harness
        .enroll_second_device(
            &alice_dev1,
            "alice_d2_t316",
            "dev_alice_2_t316",
            "AliceVault2!316",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t316",
            "bob.t316@veil.test",
            "BobLeasePw!316",
            "dev_bob_t316",
            "BobVault!316",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice_dev1, "T3-16 Device Revoke")
        .await;
    harness
        .grant_workspace_member(&alice_dev1, &ws_id, &bob, "editor")
        .await;

    let d1_stack =
        harness.build_desktop_stack(&alice_dev1.config_dir, true, Duration::from_millis(75));
    let d2_stack =
        harness.build_desktop_stack(&alice_dev2.config_dir, false, Duration::from_secs(45));
    let d1_sid = harness.login_and_unlock(&d1_stack.state, &alice_dev1).await;
    let d2_sid = harness.login_and_unlock(&d2_stack.state, &alice_dev2).await;

    let res_id = harness
        .create_markdown_doc(&d1_stack, &alice_dev1, &ws_id, "/Revoke316.md", "REV_316")
        .await;

    // Alice on dev_1 opens editable -> acquires lease + running heartbeat.
    let open = d1_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev1.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(open.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(d1_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Revoke dev_1 remotely from dev_2 -> server atomically cascades dev_1's lease deletion.
    harness.step_up(&d2_stack.state, &alice_dev2).await;
    let _ = revoke_account_device_inner(
        &d2_stack.state,
        RevokeAccountDeviceRequest {
            device_id: alice_dev1.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(d2_sid),
        },
    )
    .await
    .unwrap();

    // Server lease is immediately gone (zero TTL wait).
    assert!(!harness.server_get_lease(&bob, &ws_id, &res_id).await.active);

    // dev_1's bound session was atomically revoked with dev_1: heartbeat halts cleanly on 401.
    for _ in 0..30 {
        if d1_stack.state.active_edit_lease_heartbeat_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(d1_stack.state.active_edit_lease_heartbeat_count(), 0);

    // Next IPC call on dev_1's bound session fails closed with SESSION_REVOKED.
    let bound_err = acquire_document_edit_lease_inner(
        &d1_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(d1_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bound_err.ipc_code(), "SESSION_REVOKED");

    // Triggering session RAM purge on dev_1 scrubs all open docs & secrets immediately.
    let purge_hits = Arc::new(AtomicUsize::new(0));
    let p_clone = Arc::clone(&purge_hits);
    let _hook = d1_stack
        .state
        .session_purge_registry()
        .register_hook(move |_| {
            p_clone.fetch_add(1, Ordering::SeqCst);
        });
    let _ = d1_stack.state.lock_session();
    assert_eq!(d1_stack.state.open_document_session_count(), 0);
    assert!(purge_hits.load(Ordering::SeqCst) >= 1);

    // A fresh unbound session signing with revoked dev_1 hits require_device_pop -> DPOP_DEVICE_REVOKED!
    let fresh_d1_sid = harness.login_and_unlock(&d1_stack.state, &alice_dev1).await;
    let dpop_err = acquire_document_edit_lease_inner(
        &d1_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(fresh_d1_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(dpop_err.ipc_code(), "DPOP_DEVICE_REVOKED");

    // Also verify self-revocation on dev_2 directly purges RAM + transitions to Unauthenticated.
    let d2_open = d2_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev2.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(d2_open.edit_lease.as_ref().unwrap().acquired);
    harness.step_up(&d2_stack.state, &alice_dev2).await;
    let _ = revoke_account_device_inner(
        &d2_stack.state,
        RevokeAccountDeviceRequest {
            device_id: alice_dev2.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(d2_sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        d2_stack.state.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
    assert_eq!(d2_stack.state.open_document_session_count(), 0);
    assert_eq!(d2_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(!harness.server_get_lease(&bob, &ws_id, &res_id).await.active);
}

/// T3-17 (Rust+Server): Same-user `alice@dev_1` holds lease; `alice@dev_2` opens editable ->
/// receives `acquired: false, holder_user_id: alice, is_self: false` (no `lease_token`) and
/// starts ZERO heartbeats on `dev_2`.
#[tokio::test]
async fn t3_17_same_user_second_device_sees_device_scoped_conflict_with_zero_heartbeat() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice_dev1 = harness
        .provision_user(
            "alice_d1_t317",
            "alice.t317@veil.test",
            "AliceLeasePw!317",
            "dev_alice_1_t317",
            "AliceVault1!317",
        )
        .await;
    let alice_dev2 = harness
        .enroll_second_device(
            &alice_dev1,
            "alice_d2_t317",
            "dev_alice_2_t317",
            "AliceVault2!317",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice_dev1, "T3-17 Multi-Device")
        .await;

    let d1_stack =
        harness.build_desktop_stack(&alice_dev1.config_dir, false, Duration::from_secs(45));
    let d2_stack =
        harness.build_desktop_stack(&alice_dev2.config_dir, true, Duration::from_millis(70));
    let _d1_sid = harness.login_and_unlock(&d1_stack.state, &alice_dev1).await;
    let _d2_sid = harness.login_and_unlock(&d2_stack.state, &alice_dev2).await;

    let res_id = harness
        .create_markdown_doc(&d1_stack, &alice_dev1, &ws_id, "/MultiDev.md", "multidev")
        .await;

    let d1_open = d1_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev1.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(d1_open.edit_lease.as_ref().unwrap().acquired);
    assert!(d1_open.edit_lease.as_ref().unwrap().is_self);

    harness.proxy_controls.reset_counts();
    let d2_open = d2_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev2.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let d2_lease = d2_open
        .edit_lease
        .as_ref()
        .expect("device-scoped conflict DTO on dev_2");
    assert!(!d2_lease.acquired);
    assert!(!d2_lease.is_self);
    assert_eq!(d2_lease.holder_user_id, alice_dev1.user_id);
    assert_eq!(d2_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_ipc_payload_contains_no_secrets(&serde_json::to_value(&d2_open).unwrap(), &[]);

    // Confirm raw HTTP response to dev_2 also omitted lease_token and zero renewal POSTs follow.
    let wire = harness.proxy_controls.captured_wire_snapshot();
    assert!(
        wire.iter()
            .all(|r| !r.response_body.contains("lease_token"))
    );
    let posts_now = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(harness.proxy_controls.post_count(), posts_now);
}

/// T3-18 (Rust+Server): Admin force-releases `alice`'s lease and `bob` acquires -> `alice`'s next
/// heartbeat sees `acquired: false`, halts cleanly, and `bob`'s lease stays uncontested.
#[tokio::test]
async fn t3_18_admin_force_release_and_bob_acquire_halts_alice_heartbeat_cleanly() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t318",
            "owner.t318@veil.test",
            "OwnerLeasePw!318",
            "dev_owner_t318",
            "OwnerVault!318",
        )
        .await;
    let ws_admin = harness
        .provision_user(
            "wsadmin_t318",
            "wsadmin.t318@veil.test",
            "WsAdminLeasePw!318",
            "dev_wsadmin_t318",
            "WsAdminVault!318",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t318",
            "alice.t318@veil.test",
            "AliceLeasePw!318",
            "dev_alice_t318",
            "AliceVault!318",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t318",
            "bob.t318@veil.test",
            "BobLeasePw!318",
            "dev_bob_t318",
            "BobVault!318",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &owner, "T3-18 Halt")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &ws_admin, "admin")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;

    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/Halt318.md", "halt318")
        .await;

    // Pre-authenticate ws_admin (with step-up), bob, and alice BEFORE Alice opens the document
    // so zero virtual-clock TOTP advances occur while Alice's 120s lease is active.
    let ws_admin_stack =
        harness.build_desktop_stack(&ws_admin.config_dir, false, Duration::from_secs(45));
    let ws_admin_sid = harness
        .login_and_unlock(&ws_admin_stack.state, &ws_admin)
        .await;
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;
    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(75));
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    harness.step_up(&ws_admin_stack.state, &ws_admin).await;

    let open_a = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(open_a.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Pause Alice's next heartbeat POST at the proxy before admin force-releases & Bob acquires.
    let (entered_hb, release_hb) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb.notified().await;

    let forced = release_document_edit_lease_inner(
        &ws_admin_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(ws_admin_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released && forced.forced);

    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired);

    harness.proxy_controls.reset_counts();
    // Release Alice's paused heartbeat POST -> server returns acquired: false (held by Bob) -> halts!
    release_hb.notify_one();
    for _ in 0..30 {
        if alice_stack.state.active_edit_lease_heartbeat_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    let posts_stopped = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(harness.proxy_controls.post_count(), posts_stopped);

    let bob_status = harness.server_get_lease(&bob, &ws_id, &res_id).await;
    assert!(bob_status.active);
    assert_eq!(bob_status.lease.unwrap().holder_user_id, bob.user_id);
}

// ===========================================================================
// TIER 4 — REAL-WORLD APPLICATION SCENARIOS (Desktop/CLI: 7 Workflows)
// ===========================================================================

/// T4-01: Normal Collaborative Handoff (`.docx` editable open -> 2 heartbeat renewals ->
/// Hub presence matched client-side -> save & close -> best-effort DELETE -> seamless handoff to Bob).
#[tokio::test]
async fn t4_01_normal_collaborative_handoff_with_heartbeats_presence_and_clean_release() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t401",
            "alice.t401@veil.test",
            "AliceLeasePw!401",
            "dev_alice_t401",
            "AliceVault!401",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t401",
            "bob.t401@veil.test",
            "BobLeasePw!401",
            "dev_bob_t401",
            "BobVault!401",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "T4-01 Collab Handoff")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let docx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            "/",
            "Quarterly_Plan_T401",
            OfficeDocumentFormat::Docx,
        )
        .await;

    // 1. Alice opens .docx editable via LOK InProcessMockPipe -> acquires 120s lease.
    harness.proxy_controls.reset_counts();
    let alice_open = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let initial_lease = alice_open.document.edit_lease.expect("Alice lease");
    assert!(initial_lease.acquired && initial_lease.is_self);
    assert_eq!(
        (initial_lease.expires_at - initial_lease.acquired_at).num_seconds(),
        120
    );

    // 2. Heartbeat renews twice across 90s of virtual clock time.
    harness.clock.advance_secs(45);
    let mut mid_lease = harness
        .server_get_lease(&alice, &ws_id, &docx_res)
        .await
        .lease
        .unwrap();
    for _ in 0..80 {
        if mid_lease.expires_at > initial_lease.expires_at {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        mid_lease = harness
            .server_get_lease(&alice, &ws_id, &docx_res)
            .await
            .lease
            .unwrap();
    }
    assert!(mid_lease.expires_at > initial_lease.expires_at);

    harness.clock.advance_secs(45);
    let mut renewed_lease = harness
        .server_get_lease(&alice, &ws_id, &docx_res)
        .await
        .lease
        .unwrap();
    for _ in 0..80 {
        if renewed_lease.expires_at > mid_lease.expires_at {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        renewed_lease = harness
            .server_get_lease(&alice, &ws_id, &docx_res)
            .await
            .lease
            .unwrap();
    }
    assert!(renewed_lease.expires_at > mid_lease.expires_at);

    // 3. Bob opens Hub -> joins list_workspace_entries + list_workspace_edit_leases by resource_id.
    let bob_entries = bob_stack
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    let bob_leases = list_workspace_edit_leases_inner(
        &bob_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_entries.entries.iter().any(|e| {
        e.resource_id.as_deref() == Some(docx_res.as_str())
            && e.virtual_path.ends_with("Quarterly_Plan_T401.docx")
    }));
    assert_eq!(bob_leases.leases.len(), 1);
    assert_eq!(bob_leases.leases[0].resource_id, docx_res);
    assert_eq!(bob_leases.leases[0].holder_user_id, alice.user_id);
    assert!(!bob_leases.leases[0].is_self);

    // 4. Alice saves and closes tab -> best-effort DELETE releases lease.
    let _ = alice_stack
        .lok
        .save_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: alice_open.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    let _ = alice_stack
        .lok
        .close_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            EditorIoCloseRequest {
                document_session_id: alice_open.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(
        harness
            .wait_for_lease_released(&bob, &ws_id, &docx_res)
            .await
    );

    // 5. Bob refreshes Hub (badge gone) and opens .docx editable -> acquired: true, is_self: true.
    let bob_leases_after = list_workspace_edit_leases_inner(
        &bob_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_leases_after.leases, Vec::new());

    let bob_open = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_lease = bob_open.document.edit_lease.expect("Bob acquired lease");
    assert!(bob_lease.acquired && bob_lease.is_self);
    assert_eq!(bob_lease.holder_user_id, bob.user_id);
}

/// T4-02 (Rust half): Accidental Concurrent Edit -> Open Read-Only -> Edit Anyway -> Conflict Copy
/// without stealing Alice's lease or losing Bob's edits.
#[tokio::test]
async fn t4_02_read_only_to_edit_anyway_to_conflict_copy_without_stealing_lease() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t402",
            "alice.t402@veil.test",
            "AliceLeasePw!402",
            "dev_alice_t402",
            "AliceVault!402",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t402",
            "bob.t402@veil.test",
            "BobLeasePw!402",
            "dev_bob_t402",
            "BobVault!402",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice, "T4-02 Edit Anyway")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, false, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "/Collab.md", "v1 baseline")
        .await;

    // 1. Alice opens editable and holds active lease.
    let alice_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert!(alice_open.document.edit_lease.as_ref().unwrap().acquired);

    // 2. Bob chooses Open Read-Only -> 0 POSTs, writes refused, 0 storage writes.
    harness.proxy_controls.reset_counts();
    bob_stack.spy_storage.reset_counts();
    let bob_ro = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: true,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_ro.document.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(bob_ro.document.edit_lease.is_none());
    Story194DesktopHarness::assert_read_only_text_refusals(
        &bob_stack,
        bob_ro.document.document_session_id,
        bob_sid,
        &ws_id,
        &res_id,
    )
    .await;
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(bob_stack.spy_storage.put_count(), 0);
    let _ = bob_stack
        .editor_io
        .close_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoCloseRequest {
                document_session_id: bob_ro.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();

    // 3. Bob re-opens with Edit Anyway (read_only: false, skip_edit_lease: true) -> 0 POSTs,
    //    does NOT steal Alice's lease!
    let bob_ea = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_ea.document.access_mode, CapabilityAccessMode::Editable);
    assert!(bob_ea.document.edit_lease.is_none());
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(bob_stack.state.active_edit_lease_heartbeat_count(), 0);

    // 4. Alice saves revision v2; Bob edits and saves -> hits storage_conflict -> saves conflict copy!
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "v2 by Alice".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_open.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_ea.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "v2 concurrent by Bob".to_owned(),
                },
            },
        )
        .unwrap();
    let conflict_err = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_ea.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(conflict_err.ipc_code(), "storage_conflict");

    // Bob saves a conflict copy cleanly with zero data loss; Alice still owns the original lease!
    harness.step_up(&bob_stack.state, &bob).await;
    let copy_dto = save_document_as_copy_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: bob_ea.document.document_session_id,
            expected_session_id: Some(bob_sid),
            device_id: Some(bob.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert_ne!(copy_dto.resource_id, res_id);

    let alice_lease = harness.server_get_lease(&alice, &ws_id, &res_id).await;
    assert!(alice_lease.active);
    assert_eq!(alice_lease.lease.unwrap().holder_user_id, alice.user_id);
}

/// T4-04: Workspace Admin Emergency Release Lock + Audited Takeover (non-admin fails 403,
/// Admin force-release writes verified opaque audit chain, Bob acquires, Alice's heartbeat halts).
#[tokio::test]
async fn t4_04_workspace_admin_emergency_release_lock_and_audited_takeover() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let owner = harness
        .provision_user(
            "owner_t404",
            "owner.t404@veil.test",
            "OwnerLeasePw!404",
            "dev_owner_t404",
            "OwnerVault!404",
        )
        .await;
    let ws_admin = harness
        .provision_user(
            "wsadmin_t404",
            "wsadmin.t404@veil.test",
            "WsAdminLeasePw!404",
            "dev_wsadmin_t404",
            "WsAdminVault!404",
        )
        .await;
    let alice = harness
        .provision_user(
            "alice_t404",
            "alice.t404@veil.test",
            "AliceLeasePw!404",
            "dev_alice_t404",
            "AliceVault!404",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t404",
            "bob.t404@veil.test",
            "BobLeasePw!404",
            "dev_bob_t404",
            "BobVault!404",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &owner, "T4-04 Admin Emergency")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &ws_admin, "admin")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &alice, "editor")
        .await;
    harness
        .grant_workspace_member(&owner, &ws_id, &bob, "editor")
        .await;

    let owner_stack =
        harness.build_desktop_stack(&owner.config_dir, false, Duration::from_secs(45));
    let _owner_sid = harness.login_and_unlock(&owner_stack.state, &owner).await;
    let res_id = harness
        .create_markdown_doc(&owner_stack, &owner, &ws_id, "/Emergency404.md", "emerg")
        .await;

    // Pre-authenticate Bob, Workspace Admin, and Alice (including Bob & Admin step-up)
    // BEFORE Alice acquires the 120s lease so zero virtual-clock TOTP advances occur
    // while Alice's lease is active (both step-ups remain well within their 300s TTL).
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;
    let ws_admin_stack =
        harness.build_desktop_stack(&ws_admin.config_dir, false, Duration::from_secs(45));
    let ws_admin_sid = harness
        .login_and_unlock(&ws_admin_stack.state, &ws_admin)
        .await;
    let alice_stack =
        harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(75));
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    harness.step_up(&bob_stack.state, &bob).await;
    harness.step_up(&ws_admin_stack.state, &ws_admin).await;

    // 1. Alice opens editable with running heartbeat.
    let alice_open = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(alice_open.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // 2. Non-admin Bob cannot acquire and fails closed 403 on force=true even with step-up.
    let bob_try = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(!bob_try.acquired);

    let bob_force_err = release_document_edit_lease_inner(
        &bob_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        bob_force_err,
        DesktopError::Server { status: 403, .. }
    ));

    // 3. Workspace Admin executes audited force-release with step-up + pinned expected_session_id.
    // Pause Alice's next heartbeat POST at the proxy while Admin force-releases & Bob opens editable.
    let (entered_hb, release_hb) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb.notified().await;

    let forced = release_document_edit_lease_inner(
        &ws_admin_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            force: true,
            expected_session_id: Some(ws_admin_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released && forced.forced);
    assert_eq!(
        forced.previous_holder_user_id.as_deref(),
        Some(alice.user_id.as_str())
    );

    let audit = harness.fetch_and_verify_audit_entries().await;
    assert!(audit.iter().any(|e| {
        e.action == "edit_lease.force_release"
            && e.workspace_id.as_deref() == Some(ws_id.as_str())
            && e.resource_id.as_deref() == Some(res_id.as_str())
    }));

    // 4. Bob immediately acquires; then release Alice's paused heartbeat -> observes loss and halts!
    let bob_open = bob_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(bob_open.edit_lease.as_ref().unwrap().acquired);

    release_hb.notify_one();
    for _ in 0..30 {
        if alice_stack.state.active_edit_lease_heartbeat_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    let final_lease = harness.server_get_lease(&bob, &ws_id, &res_id).await;
    assert!(final_lease.active);
    assert_eq!(final_lease.lease.unwrap().holder_user_id, bob.user_id);
}

/// T4-05: Compromised Device Revocation Mid-Edit -> atomic server cascade -> immediate Bob takeover
/// -> `dev_1` hits `DPOP_DEVICE_REVOKED`, halts heartbeat, purges RAM, zero disk residue.
#[tokio::test]
async fn t4_05_compromised_device_revocation_mid_edit_immediate_takeover_and_full_teardown() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice_d1 = harness
        .provision_user(
            "alice_d1_t405",
            "alice.t405@veil.test",
            "AliceLeasePw!405",
            "dev_alice_1_t405",
            "AliceVault1!405",
        )
        .await;
    let alice_d2 = harness
        .enroll_second_device(
            &alice_d1,
            "alice_d2_t405",
            "dev_alice_2_t405",
            "AliceVault2!405",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t405",
            "bob.t405@veil.test",
            "BobLeasePw!405",
            "dev_bob_t405",
            "BobVault!405",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice_d1, "T4-05 Compromised Device")
        .await;
    harness
        .grant_workspace_member(&alice_d1, &ws_id, &bob, "editor")
        .await;

    let d1_stack =
        harness.build_desktop_stack(&alice_d1.config_dir, true, Duration::from_millis(70));
    let d2_stack =
        harness.build_desktop_stack(&alice_d2.config_dir, false, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, false, Duration::from_secs(45));
    let d1_sid = harness.login_and_unlock(&d1_stack.state, &alice_d1).await;
    let d2_sid = harness.login_and_unlock(&d2_stack.state, &alice_d2).await;
    let _bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let sentinel = "COMPROMISED_DEVICE_PLAINTEXT_SENTINEL_405";
    let res_id = harness
        .create_markdown_doc(&d1_stack, &alice_d1, &ws_id, "/Secret405.md", sentinel)
        .await;

    let open = d1_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_d1.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(open.edit_lease.as_ref().unwrap().acquired);
    assert_eq!(d1_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Revoke compromised dev_1 from dev_2.
    harness.step_up(&d2_stack.state, &alice_d2).await;
    let _ = revoke_account_device_inner(
        &d2_stack.state,
        RevokeAccountDeviceRequest {
            device_id: alice_d1.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(d2_sid),
        },
    )
    .await
    .unwrap();

    // Bob immediately opens editable with zero TTL wait.
    let bob_open = bob_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let bob_lease = bob_open.edit_lease.expect("Bob immediate lease");
    assert!(bob_lease.acquired && bob_lease.is_self);

    // Compromised dev_1 heartbeat halts cleanly when its bound session is revoked with dev_1.
    for _ in 0..30 {
        if d1_stack.state.active_edit_lease_heartbeat_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(d1_stack.state.active_edit_lease_heartbeat_count(), 0);

    let bound_err = list_workspace_edit_leases_inner(
        &d1_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(d1_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bound_err.ipc_code(), "SESSION_REVOKED");

    let purge_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&purge_hits);
    let _hook = d1_stack
        .state
        .session_purge_registry()
        .register_hook(move |_| {
            ph.fetch_add(1, Ordering::SeqCst);
        });
    let _ = d1_stack.state.lock_session();
    assert_eq!(d1_stack.state.open_document_session_count(), 0);
    assert!(purge_hits.load(Ordering::SeqCst) >= 1);

    // And an unbound session presenting revoked dev_1's DPoP proof fails with DPOP_DEVICE_REVOKED.
    let fresh_d1_sid = harness.login_and_unlock(&d1_stack.state, &alice_d1).await;
    let dpop_err = list_workspace_edit_leases_inner(
        &d1_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(fresh_d1_sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(dpop_err.ipc_code(), "DPOP_DEVICE_REVOKED");

    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &[sentinel]);
    assert_zero_plaintext_fragments_on_disk(&alice_d1.config_dir, &[sentinel]);
}

/// T4-06: Multi-Tab Workspace Switching, Display-Protection Loss & Idle-Lock Under `10s` Server Stall.
#[tokio::test]
async fn t4_06_multi_tab_workspace_switch_display_loss_and_idle_lock_under_10s_stall() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t406",
            "alice.t406@veil.test",
            "AliceLeasePw!406",
            "dev_alice_t406",
            "AliceVault!406",
        )
        .await;
    let ws_1 = harness
        .create_workspace(&admin, &alice, "T4-06 Workspace 1")
        .await;
    let _ws_2 = harness
        .create_workspace(&admin, &alice, "T4-06 Workspace 2")
        .await;

    let stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_millis(80));
    let _sid0 = harness.login_and_unlock(&stack.state, &alice).await;
    let (protector, dp_mgr) = Story194DesktopHarness::attach_mock_display_protection(&stack.state);

    let s1 = "T406_TAB_ONE_PLAINTEXT_SENTINEL";
    let s2 = "T406_TAB_TWO_PLAINTEXT_SENTINEL";
    let res_1 = harness
        .create_markdown_doc(&stack, &alice, &ws_1, "/Tab1.md", s1)
        .await;
    let res_2 = harness
        .create_markdown_doc(&stack, &alice, &ws_1, "/Tab2.md", s2)
        .await;

    let purge_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&purge_hits);
    let _sp_hook = stack
        .state
        .session_purge_registry()
        .register_hook(move |_| {
            ph.fetch_add(1, Ordering::SeqCst);
        });

    // Stall DELETE .../edit-lease for 10 seconds.
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(10_000, Ordering::SeqCst);

    let open_two_tabs = || async {
        let o1 = stack
            .state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_1.clone(),
                resource_id: res_1.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        let o2 = stack
            .state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_1.clone(),
                resource_id: res_2.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        assert!(o1.edit_lease.as_ref().unwrap().acquired);
        assert!(o2.edit_lease.as_ref().unwrap().acquired);
        assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 2);
        assert_eq!(stack.state.open_document_session_count(), 2);
    };

    // 1. Switch from ws_1 to ws_2 with 2 leased tabs active -> synchronous < 250ms.
    open_two_tabs().await;
    let sid = stack.state.session_state().session_id.unwrap();
    let t0 = Instant::now();
    let _ = stack
        .state
        .purge_documents_for_workspace_switch_for_session(sid);
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);

    // 2. Reopen 2 tabs and trip display protection -> synchronous < 250ms.
    open_two_tabs().await;
    let t0 = Instant::now();
    Story194DesktopHarness::trip_display_protection_unhealthy(&protector, &dp_mgr);
    handle_display_protection_loss(&stack.state, &dp_mgr, |_, _| {});
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    Story194DesktopHarness::restore_display_protection_healthy(&protector, &dp_mgr);

    // 3. Unlock vault after display-protection zeroization, reopen 2 tabs, and hit idle-lock.
    let _ = harness.login_and_unlock(&stack.state, &alice).await;
    open_two_tabs().await;
    let before_p = purge_hits.load(Ordering::SeqCst);
    let t0 = Instant::now();
    let _ = stack.state.lock_session();
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert_eq!(stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert!(purge_hits.load(Ordering::SeqCst) > before_p);

    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &[s1, s2]);
    assert_zero_plaintext_fragments_on_disk(&alice.config_dir, &[s1, s2]);
}

/// T4-07: Same-User Multi-Device Editing (`dev_1` Laptop vs `dev_2` Workstation):
/// `dev_1` holds lease -> `dev_2` sees `is_self: false` -> Read-Only enforced on `dev_2` ->
/// `dev_1` closes -> `dev_2` seamlessly acquires editable lease.
#[tokio::test]
async fn t4_07_same_user_multi_device_laptop_to_workstation_handoff() {
    let harness = Story194DesktopHarness::spawn().await;
    let admin = harness.bootstrap_admin().await;
    let alice_laptop = harness
        .provision_user(
            "alice_lap_t407",
            "alice.t407@veil.test",
            "AliceLeasePw!407",
            "dev_alice_laptop_407",
            "AliceLaptopVault!407",
        )
        .await;
    let alice_workstation = harness
        .enroll_second_device(
            &alice_laptop,
            "alice_ws_t407",
            "dev_alice_workstation_407",
            "AliceWorkstationVault!407",
        )
        .await;

    let ws_id = harness
        .create_workspace(&admin, &alice_laptop, "T4-07 Multi-Device")
        .await;

    let lap_stack =
        harness.build_desktop_stack(&alice_laptop.config_dir, false, Duration::from_secs(45));
    let ws_stack = harness.build_desktop_stack(
        &alice_workstation.config_dir,
        true,
        Duration::from_millis(80),
    );
    let lap_sid = harness
        .login_and_unlock(&lap_stack.state, &alice_laptop)
        .await;
    let ws_sid = harness
        .login_and_unlock(&ws_stack.state, &alice_workstation)
        .await;

    let res_id = harness
        .create_markdown_doc(
            &lap_stack,
            &alice_laptop,
            &ws_id,
            "/SyncNotes.md",
            "# Notes",
        )
        .await;

    // 1. Laptop opens .md editable -> acquires lease.
    let lap_open = lap_stack
        .editor_io
        .open_editable_document(
            &lap_stack.state,
            &lap_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice_laptop.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(lap_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert!(lap_open.document.edit_lease.as_ref().unwrap().acquired);
    assert!(lap_open.document.edit_lease.as_ref().unwrap().is_self);

    // 2. Workstation lists Hub leases -> sees active lease with is_self: false (device-scoped).
    let ws_list = list_workspace_edit_leases_inner(
        &ws_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(ws_sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(ws_list.leases.len(), 1);
    assert_eq!(ws_list.leases[0].holder_user_id, alice_laptop.user_id);
    assert!(!ws_list.leases[0].is_self);

    // 3. Workstation attempts editable open -> acquired: false, is_self: false, zero heartbeat.
    let ws_conflict = ws_stack
        .editor_io
        .open_editable_document(
            &ws_stack.state,
            &ws_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice_workstation.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(ws_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let conflict_lease = ws_conflict.document.edit_lease.as_ref().unwrap();
    assert!(!conflict_lease.acquired);
    assert!(!conflict_lease.is_self);
    assert_eq!(ws_stack.state.active_edit_lease_heartbeat_count(), 0);
    let _ = ws_stack
        .editor_io
        .close_document(
            &ws_stack.state,
            &ws_stack.editor,
            EditorIoCloseRequest {
                document_session_id: ws_conflict.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();

    // 4. Workstation opens Read-Only -> writes refused, 0 storage writes.
    ws_stack.spy_storage.reset_counts();
    let ws_ro = ws_stack
        .editor_io
        .open_editable_document(
            &ws_stack.state,
            &ws_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice_workstation.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(ws_sid),
                close_previous_editor_sessions: true,
                read_only: true,
                skip_edit_lease: true,
            },
        )
        .await
        .unwrap();
    Story194DesktopHarness::assert_read_only_text_refusals(
        &ws_stack,
        ws_ro.document.document_session_id,
        ws_sid,
        &ws_id,
        &res_id,
    )
    .await;
    assert_eq!(ws_stack.spy_storage.put_count(), 0);
    let _ = ws_stack
        .editor_io
        .close_document(
            &ws_stack.state,
            &ws_stack.editor,
            EditorIoCloseRequest {
                document_session_id: ws_ro.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();

    // 5. Laptop closes tab -> releases lease -> Workstation opens editable & acquires lease!
    let _ = lap_stack
        .editor_io
        .close_document(
            &lap_stack.state,
            &lap_stack.editor,
            EditorIoCloseRequest {
                document_session_id: lap_open.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(
        harness
            .wait_for_lease_released(&alice_workstation, &ws_id, &res_id)
            .await
    );

    let ws_editable = ws_stack
        .editor_io
        .open_editable_document(
            &ws_stack.state,
            &ws_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice_workstation.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(ws_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let acquired = ws_editable.document.edit_lease.expect("Workstation lease");
    assert!(acquired.acquired && acquired.is_self);
    assert_eq!(ws_stack.state.active_edit_lease_heartbeat_count(), 1);
}

/// T4-08 (Rust+Server): Full-Stack Zero-Knowledge, Lease-Token Secrecy, and On-Disk Plaintext Scan
/// Across ALL 5 Document Formats (`.md`, `.txt`, `.docx`, `.xlsx`, `.pptx`).
#[tokio::test]
async fn t4_08_full_stack_zero_knowledge_lease_token_secrecy_and_disk_scan_across_five_formats() {
    let harness = Story194DesktopHarness::spawn().await;
    let global_admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t408",
            "alice.t408@veil.test",
            "AliceLeasePw!408",
            "dev_alice_t408",
            "AliceVault!408",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t408",
            "bob.t408@veil.test",
            "BobLeasePw!408",
            "dev_bob_t408",
            "BobVault!408",
        )
        .await;

    let ws_id = harness
        .create_workspace(&global_admin, &alice, "T4-08 Zero Knowledge Five Formats")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack(&alice.config_dir, true, Duration::from_secs(45));
    let bob_stack = harness.build_desktop_stack(&bob.config_dir, true, Duration::from_secs(45));
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let sentinel_name = "TOP_SECRET_MERGER_2026";
    let sentinel_folder = "/Board/Secret";
    let sentinel_plaintext = "CONFIDENTIAL_PLAINTEXT_SENTINEL";
    let sentinels = [
        sentinel_name,
        "TOP_SECRET_MERGER_2026.docx",
        "TOP_SECRET_MERGER_2026.xlsx",
        "TOP_SECRET_MERGER_2026.pptx",
        "TOP_SECRET_MERGER_2026.md",
        "TOP_SECRET_MERGER_2026.txt",
        "Board/Secret",
        sentinel_plaintext,
    ];

    // Create all 5 formats containing sentinel names/paths/plaintext.
    let md_res = harness
        .create_markdown_doc(
            &alice_stack,
            &alice,
            &ws_id,
            &format!("{sentinel_folder}/{sentinel_name}.md"),
            sentinel_plaintext,
        )
        .await;
    let txt_res = harness
        .create_txt_doc(
            &alice_stack,
            &alice,
            &ws_id,
            sentinel_folder,
            &format!("{sentinel_name}.txt"),
            sentinel_plaintext,
        )
        .await;
    let docx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            sentinel_folder,
            sentinel_name,
            OfficeDocumentFormat::Docx,
        )
        .await;
    let xlsx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            sentinel_folder,
            sentinel_name,
            OfficeDocumentFormat::Xlsx,
        )
        .await;
    let pptx_res = harness
        .create_office_doc(
            &alice_stack,
            &alice,
            &ws_id,
            sentinel_folder,
            sentinel_name,
            OfficeDocumentFormat::Pptx,
        )
        .await;

    let all_resources = [
        md_res.clone(),
        txt_res.clone(),
        docx_res.clone(),
        xlsx_res.clone(),
        pptx_res.clone(),
    ];
    harness.proxy_controls.reset_counts();

    // 1. Alice acquires editable leases across all 5 formats.
    let mut alice_doc_ids = Vec::new();
    for res_id in &all_resources {
        let open = alice_stack
            .state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        let lease = open.edit_lease.as_ref().expect("acquired lease");
        assert!(lease.acquired && lease.is_self);
        assert_ipc_payload_contains_no_secrets(
            &serde_json::to_value(&open).unwrap(),
            &[sentinel_plaintext],
        );
        alice_doc_ids.push(open.document_session_id);
    }

    // 2. Bob lists workspace leases (all 5 active) and tests conflict acquire on each.
    let bob_list = list_workspace_edit_leases_inner(
        &bob_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_list.leases.len(), 5);
    assert_ipc_payload_contains_no_secrets(&serde_json::to_value(&bob_list).unwrap(), &sentinels);

    for res_id in &all_resources {
        let conflict: DocumentEditLeaseDto = acquire_document_edit_lease_inner(
            &bob_stack.state,
            AcquireDocumentEditLeaseRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                ttl_secs: None,
                expected_session_id: Some(bob_sid),
            },
        )
        .await
        .unwrap();
        assert!(!conflict.acquired && !conflict.is_self);
        assert_ipc_payload_contains_no_secrets(
            &serde_json::to_value(&conflict).unwrap(),
            &sentinels,
        );
    }

    // 3. Alice (Owner) force-releases docx_res (audited) and closes all remaining tabs.
    harness.step_up(&alice_stack.state, &alice).await;
    let forced = release_document_edit_lease_inner(
        &alice_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: docx_res.clone(),
            force: true,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released && forced.forced);
    assert_ipc_payload_contains_no_secrets(&serde_json::to_value(&forced).unwrap(), &sentinels);

    for doc_id in alice_doc_ids {
        let _ = alice_stack.state.close_document_session(doc_id);
    }

    // 4. Verify lease_token secrecy on wire: EVERY GET and EVERY conflict POST (acquired: false)
    //    must omit lease_token completely.
    let wire = harness.proxy_controls.captured_wire_snapshot();
    assert!(!wire.is_empty());
    for rec in &wire {
        if rec.method == "GET" {
            assert!(
                !rec.response_body.contains("lease_token"),
                "GET {} leaked lease_token",
                rec.path_and_query
            );
        } else if rec.method == "POST" && rec.response_body.contains("\"acquired\":false") {
            assert!(
                !rec.response_body.contains("lease_token"),
                "conflict POST {} leaked lease_token",
                rec.path_and_query
            );
        }
    }

    // 5. Verify ZERO sentinel strings anywhere in edit-lease wire traffic OR server audit chain.
    let audit_entries = harness.fetch_and_verify_audit_entries().await;
    assert_wire_and_audit_zero_knowledge(&wire, &audit_entries, &sentinels);

    // 6. Verify ZERO plaintext fragments or sentinel filenames on disk (sync_root + config dirs).
    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &sentinels);
    assert_zero_plaintext_fragments_on_disk(&alice.config_dir, &sentinels);
    assert_zero_plaintext_fragments_on_disk(&bob.config_dir, &sentinels);
}
