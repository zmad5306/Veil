//! End-to-End Integration & Adversarial Security Suite for ADR-005 Story 4 / Milestone M5
//! (Desktop Rust IPC Fresh-Blob Commitments, Pre-Decryption Rollback/Tamper Detection,
//! Crash-Safe Zero-`IfMatch` Writes, Definitive-4xx Cleanup, and H-7 Manifest-404 Hardening).
//!
//! Runs against a real in-process `veil-server` (`require_device_pop: true`), real blind storage
//! wrapped in [`SpyStorageBackend`] (counting every `IfMatch`, `Any`, `IfNotExists`, and `delete_blob`
//! call), a programmable Axum MITM proxy, and real [`DesktopAppState`] + [`EditorIoService`] +
//! [`EditorRuntimeManager`] + IPC `_inner` handlers.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use chrono::Utc;
use clap::Parser as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    BlobFreshnessCommitmentInputDto, Cli, CliClock, CliError, ERR_AUDIT_ANCHORING_UNAVAILABLE,
    ERR_BLOB_ROLLBACK_DETECTED, ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED,
    ERR_WKEK_COMMITMENT_INVALID, EncryptedAccountRootKeystore, EncryptedDeviceKeystore,
    ScriptedSecretInput, SecretText, SessionStore, VeilApiClient, WORKSPACE_MANIFEST_RESOURCE_ID,
    WorkspaceAuthorityStatementInputDto, WorkspaceStateStore, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    KdfParams, MemoryLockPolicy, OpaqueBlobName, PurgeRegistry, SignedBlobFreshnessCommitment,
    UnsignedBlobFreshnessCommitment, UnsignedWorkspaceAuthorityStatement, WorkspaceAuthorityMember,
    WorkspaceAuthorityRole, sign_workspace_authority_statement,
};
use veil_desktop::{
    CreateOfficeDocumentRequest, CreateWikiPageRequest, CreateWikiSubpageRequest,
    CreateWorkspaceFolderRequest, DeleteWorkspaceItemRequest, DesktopAppState, DesktopError,
    DesktopRuntimeConfig, EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest,
    EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest,
    ForceOverwriteDocumentSessionRequest, ListWorkspaceEntriesRequest, LoginRequest,
    LokBridgeConfig, LokBridgeManager, LokWorkerLaunchMode, MoveWorkspaceItemRequest,
    NoopLokEventSink, OfficeDocumentFormat, OpenDocumentSessionRequest,
    ReloadDocumentSessionRequest, RenameWorkspaceItemRequest, RotateWorkspaceWkekRequest,
    SaveDocumentAsCopyRequest, SessionLifecycleStatus, StorageBackendConfig, UnlockVaultRequest,
    VerifyTotpRequest, WorkspaceItemKind, create_office_document_inner,
    create_workspace_folder_inner, delete_workspace_item_inner,
    force_overwrite_document_session_inner, move_workspace_item_inner,
    reload_document_session_inner, rename_workspace_item_inner, rotate_workspace_wkek_inner,
    save_document_as_copy_inner, wiki_create_page_inner, wiki_create_subpage_inner,
};
use veil_server::{
    AppState, Argon2Config, CapabilitySigner, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _,
    SecretBytes32, ServerConfig, SignedCapabilityClaim, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
    WorkspaceId as StorageWsId, WriteCondition,
};

// ---------------------------------------------------------------------------
// Programmable Axum MITM Proxy + Spy Storage Backend
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RequestInterceptor = Arc<dyn Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;
type ResponseCapture = Arc<dyn Fn(&str, &str, &Value) + Send + Sync>;

/// Re-signs `body["capability_claim"]` with the real server `CapabilitySigner` so compromised-server
/// MITM mutators produce 100% authentic server-signed `CapabilityClaims` (passing Step 3 consistency
/// and genuinely exercising Step 6+ local monotonic pin, fork, and role/signature verification).
fn resign_capability_claim_in_retrieve_json(signer: &CapabilitySigner, body: &mut Value) {
    let mut signed: SignedCapabilityClaim =
        serde_json::from_value(body["capability_claim"].clone()).unwrap();
    signed.claims.current_blob_id = body["current_blob_id"].as_str().map(str::to_owned);
    signed.claims.current_blob_sha256_hex =
        body["current_blob_sha256_hex"].as_str().map(str::to_owned);
    signed.claims.current_revision = body["current_revision"].as_u64();
    if let Some(kv) = body["current_key_version"].as_u64() {
        signed.claims.key_version = u32::try_from(kv).unwrap();
    }
    let resigned = signer.sign_claims(signed.claims).unwrap();
    body["capability_claim"] = serde_json::to_value(&resigned).unwrap();
}

/// Applies a [`SignedBlobFreshnessCommitment`] onto a `POST /v1/keys/envelopes/retrieve` JSON body
/// and re-signs its `capability_claim` with the real server `CapabilitySigner`.
fn apply_signed_commitment_to_retrieve_json(
    signer: &CapabilitySigner,
    body: &mut Value,
    signed: &SignedBlobFreshnessCommitment,
) {
    let dto = BlobFreshnessCommitmentInputDto::from_signed(signed, None);
    body["current_blob_id"] = json!(signed.blob_id);
    body["current_key_version"] = json!(signed.key_version);
    body["current_revision"] = json!(signed.revision);
    body["current_blob_sha256_hex"] = json!(dto.blob_ciphertext_sha256_hex);
    body["prev_blob_sha256_hex"] = json!(hex::encode(signed.prev_blob_sha256));
    body["commitment_signature_algorithm"] = json!(dto.commitment_signature_algorithm);
    body["commitment_authority_seq"] = json!(dto.commitment_authority_seq);
    body["commitment_signer_user_id"] = json!(signed.signer_user_id);
    body["commitment_signer_root_generation"] = json!(dto.commitment_signer_root_generation);
    body["commitment_signer_roster_seq"] = json!(dto.commitment_signer_roster_seq);
    body["commitment_signer_device_id"] = json!(signed.signer_device_id);
    body["commitment_signature_b64"] = json!(dto.commitment_signature_b64);
    body["commitment_pq_signature_b64"] = json!(dto.commitment_pq_signature_b64);
    resign_capability_claim_in_retrieve_json(signer, body);
}

#[derive(Clone, Default)]
#[allow(clippy::struct_field_names)]
struct ProxyCounters {
    post_envelopes: Arc<AtomicUsize>,
    post_rotate: Arc<AtomicUsize>,
    post_commitment: Arc<AtomicUsize>,
    post_manifest_commitment: Arc<AtomicUsize>,
    get_historical_signers: Arc<AtomicUsize>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.post_envelopes.store(0, Ordering::SeqCst);
        self.post_rotate.store(0, Ordering::SeqCst);
        self.post_commitment.store(0, Ordering::SeqCst);
        self.post_manifest_commitment.store(0, Ordering::SeqCst);
        self.get_historical_signers.store(0, Ordering::SeqCst);
    }

    fn commitment(&self) -> usize {
        self.post_commitment.load(Ordering::SeqCst)
    }

    fn manifest_commitment(&self) -> usize {
        self.post_manifest_commitment.load(Ordering::SeqCst)
    }

    fn rotate(&self) -> usize {
        self.post_rotate.load(Ordering::SeqCst)
    }

    fn historical_signers(&self) -> usize {
        self.get_historical_signers.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: String,
    http: reqwest::Client,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    capture: Arc<Mutex<Option<ResponseCapture>>>,
}

async fn mitm_proxy_handler(
    State(state): State<MitmProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
    let path_only = req.uri().path().to_owned();

    if method == axum::http::Method::GET && path_only.contains("/historical-signers/") {
        state
            .counters
            .get_historical_signers
            .fetch_add(1, Ordering::SeqCst);
    } else if method == axum::http::Method::POST {
        if path_only.ends_with("/envelopes") || path_only.ends_with("/workspace-wrapped") {
            state.counters.post_envelopes.fetch_add(1, Ordering::SeqCst);
        } else if path_only == "/v1/keys/rotate" {
            state.counters.post_rotate.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/commitment") {
            state
                .counters
                .post_commitment
                .fetch_add(1, Ordering::SeqCst);
            if path_only.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment")) {
                state
                    .counters
                    .post_manifest_commitment
                    .fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let interceptor_opt = state.interceptor.lock().unwrap().clone();
    if let Some(interceptor) = interceptor_opt
        && let Some((override_status, override_json)) = interceptor(method.as_str(), &path_only)
    {
        let body = serde_json::to_vec(&override_json).unwrap();
        return Response::builder()
            .status(override_status)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
    }

    let target_url = format!("{}{}", state.upstream_base_url, path_and_query);
    let mut outbound = state.http.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
        &target_url,
    );
    for (name, val) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            continue;
        }
        outbound = outbound.header(name.as_str(), val.as_bytes());
    }
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    if !body_bytes.is_empty() {
        outbound = outbound.body(body_bytes.to_vec());
    }

    let upstream_resp = outbound.send().await.unwrap();
    let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let resp_bytes = upstream_resp.bytes().await.unwrap();

    let mut final_bytes = resp_bytes.to_vec();
    if content_type.contains("application/json")
        && let Ok(parsed) = serde_json::from_slice::<Value>(&resp_bytes)
    {
        let capture_opt = state.capture.lock().unwrap().clone();
        if let Some(cap) = capture_opt {
            cap(method.as_str(), &path_only, &parsed);
        }
        let mutator_opt = state.mutator.lock().unwrap().clone();
        if let Some(mutator) = mutator_opt {
            let mutated = mutator(method.as_str(), &path_only, parsed);
            final_bytes = serde_json::to_vec(&mutated).unwrap();
        }
    }

    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(final_bytes)).unwrap()
}

struct SpyStorageBackend {
    inner: Arc<dyn StorageBackend>,
    put_calls: AtomicUsize,
    if_not_exists_puts: AtomicUsize,
    if_match_puts: AtomicUsize,
    any_puts: AtomicUsize,
    delete_calls: AtomicUsize,
    deleted_blobs: Mutex<Vec<String>>,
    fail_puts_after: AtomicUsize, // 0 = disabled, N = fail puts with call_num >= N
    preserve_deleted_snapshot: AtomicBool,
    deleted_archive: Mutex<Vec<(String, Vec<u8>)>>,
}

impl SpyStorageBackend {
    fn wrap(inner: Arc<dyn StorageBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            put_calls: AtomicUsize::new(0),
            if_not_exists_puts: AtomicUsize::new(0),
            if_match_puts: AtomicUsize::new(0),
            any_puts: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            deleted_blobs: Mutex::new(Vec::new()),
            fail_puts_after: AtomicUsize::new(0),
            preserve_deleted_snapshot: AtomicBool::new(false),
            deleted_archive: Mutex::new(Vec::new()),
        })
    }

    fn reset(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.if_not_exists_puts.store(0, Ordering::SeqCst);
        self.if_match_puts.store(0, Ordering::SeqCst);
        self.any_puts.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.deleted_blobs.lock().unwrap().clear();
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn if_not_exists_count(&self) -> usize {
        self.if_not_exists_puts.load(Ordering::SeqCst)
    }

    fn if_match_count(&self) -> usize {
        self.if_match_puts.load(Ordering::SeqCst)
    }

    fn any_put_count(&self) -> usize {
        self.any_puts.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn set_fail_puts_after(&self, threshold: usize) {
        self.fail_puts_after.store(threshold, Ordering::SeqCst);
    }

    fn set_preserve_deleted_snapshot(&self, enabled: bool) {
        self.preserve_deleted_snapshot
            .store(enabled, Ordering::SeqCst);
    }

    fn take_archived_blob(&self, blob_id: &str) -> Option<Vec<u8>> {
        self.deleted_archive
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == blob_id)
            .map(|(_, bytes)| bytes.clone())
    }
}

impl StorageBackend for SpyStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.unmount_workspace(workspace_id)
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<StorageWsId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        let call_num = self.put_calls.fetch_add(1, Ordering::SeqCst) + 1;
        match &condition {
            WriteCondition::IfNotExists => {
                self.if_not_exists_puts.fetch_add(1, Ordering::SeqCst);
            }
            WriteCondition::IfMatch(_) => {
                self.if_match_puts.fetch_add(1, Ordering::SeqCst);
            }
            WriteCondition::Any => {
                self.any_puts.fetch_add(1, Ordering::SeqCst);
            }
        }
        let threshold = self.fail_puts_after.load(Ordering::SeqCst);
        if threshold > 0 && call_num >= threshold {
            return Box::pin(async move {
                Err(StorageError::BackendUnavailable(
                    "injected storage failure on manifest put".to_owned(),
                ))
            });
        }
        self.inner.put_blob_atomic(address, stream, condition)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        self.inner.get_blob(address)
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        let blob_id = address.blob_id.as_str().to_owned();
        self.deleted_blobs.lock().unwrap().push(blob_id.clone());
        let preserve = self.preserve_deleted_snapshot.load(Ordering::SeqCst);
        Box::pin(async move {
            if preserve
                && let Ok(obj) = self.inner.get_blob(address).await
                && let Ok((bytes, _)) = obj.into_bytes_bounded(16 * 1024 * 1024).await
            {
                self.deleted_archive.lock().unwrap().push((blob_id, bytes));
            }
            self.inner.delete_blob(address, expected_version).await
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.inner.watch_sync_state(workspace_id)
    }
}

struct Actor {
    username: String,
    user_id: String,
    device_id: String,
    config_dir: PathBuf,
    password: String,
    dev_passphrase: String,
    root_passphrase: String,
    totp_secret: String,
    root_pk_b64: String,
}

struct Story4Harness {
    server_url: String,
    proxy_url: String,
    key_vault: Arc<InMemoryKeyVaultStore>,
    capability_signer: Arc<CapabilitySigner>,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    capture: Arc<Mutex<Option<ResponseCapture>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl Story4Harness {
    async fn start() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "7a".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x7a; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-4-desktop-bootstrap-token-32".to_owned(),
        ));
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 600;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.totp_rate_limit_window_secs = 180;
        cfg.require_device_pop = true;
        cfg.require_pq_hybrid_kem = false;

        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let state = AppState::with_stores(
            Arc::new(cfg),
            Arc::new(InMemoryIdentityStore::new()),
            Arc::new(InMemoryPolicyStore::new()),
            Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
            Arc::new(InMemoryAuditStore::new()),
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let capability_signer = Arc::clone(&state.capability_signer);
        let app = build_router(state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let server_url = format!("http://{addr}");

        let counters = ProxyCounters::default();
        let mutator: Arc<Mutex<Option<ResponseMutator>>> = Arc::new(Mutex::new(None));
        let interceptor: Arc<Mutex<Option<RequestInterceptor>>> = Arc::new(Mutex::new(None));
        let capture: Arc<Mutex<Option<ResponseCapture>>> = Arc::new(Mutex::new(None));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
            interceptor: interceptor.clone(),
            capture: capture.clone(),
        };
        let proxy_app = Router::new()
            .fallback(mitm_proxy_handler)
            .with_state(proxy_state);
        let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        Self {
            server_url,
            proxy_url: format!("http://{proxy_addr}"),
            key_vault,
            capability_signer,
            counters,
            mutator,
            interceptor,
            capture,
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            clock,
            fast_kdf: KdfParams::new(1024, 1, 1).unwrap(),
        }
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn set_mutator<F>(&self, f: F)
    where
        F: Fn(&str, &str, Value) -> Value + Send + Sync + 'static,
    {
        *self.mutator.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_mutator(&self) {
        *self.mutator.lock().unwrap() = None;
    }

    fn set_interceptor<F>(&self, f: F)
    where
        F: Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync + 'static,
    {
        *self.interceptor.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_interceptor(&self) {
        *self.interceptor.lock().unwrap() = None;
    }

    fn set_capture<F>(&self, f: F)
    where
        F: Fn(&str, &str, &Value) + Send + Sync + 'static,
    {
        *self.capture.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_capture(&self) {
        *self.capture.lock().unwrap() = None;
    }

    fn advance_totp(&self) {
        self.clock.advance_secs(31);
    }

    fn totp_code(&self, secret_base32: &str) -> String {
        let bytes = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            bytes,
            None,
            "story4@veil.test".to_owned(),
        );
        let unix = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix)
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.proxy_url.clone(),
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
            self.fast_kdf,
            self.cli_clock(),
            input,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_or_else(|err| {
            panic!(
                "CLI failed ({args:?}): {err}\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&stdout),
                String::from_utf8_lossy(&stderr),
            )
        });
        serde_json::from_str(String::from_utf8(stdout).unwrap().trim()).unwrap()
    }

    async fn create_signed_actor(&self, username: &str, device_id: &str) -> Actor {
        self.create_actor_inner(username, device_id, false, true)
            .await
    }

    async fn create_legacy_unsigned_admin_actor(&self, username: &str, device_id: &str) -> Actor {
        self.create_actor_inner(username, device_id, true, false)
            .await
    }

    async fn create_actor_inner(
        &self,
        username: &str,
        device_id: &str,
        is_admin: bool,
        init_identity: bool,
    ) -> Actor {
        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{username}_{device_id}"));
        let password = format!("Pw-{username}-Strong!2026");
        let dev_passphrase = format!("DevPass-{username}-{device_id}-2026");
        let root_passphrase = format!("RootPass-{username}-2026");

        let user_id = if is_admin {
            let client = reqwest::Client::new();
            let resp = client
                .post(format!("{}/v1/admin/bootstrap", self.server_url))
                .header(
                    "x-veil-bootstrap-token",
                    "story-4-desktop-bootstrap-token-32",
                )
                .json(&json!({ "username": username, "password": password }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let reg: Value = resp.json().await.unwrap();
            reg["user_id"].as_str().unwrap().to_owned()
        } else {
            let mut reg_in = ScriptedSecretInput::from_stdin_lines([&password]);
            let reg = self
                .run_cli(
                    &config_dir,
                    &[
                        "--json",
                        "register",
                        "--username",
                        username,
                        "--password-stdin",
                    ],
                    &mut reg_in,
                )
                .await;
            reg["user_id"].as_str().unwrap().to_owned()
        };

        let mut login_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "login",
                    "--username",
                    username,
                    "--password-stdin",
                ],
                &mut login_in,
            )
            .await;

        let mut enr_in = ScriptedSecretInput::from_stdin_lines([&password]);
        let totp_enroll = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut enr_in,
            )
            .await;
        let totp_secret = totp_enroll["secret_base32"].as_str().unwrap().to_owned();

        self.advance_totp();
        let code = self.totp_code(&totp_secret);
        let mut verify_in = ScriptedSecretInput::from_stdin_lines([&code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut verify_in,
            )
            .await;

        self.advance_totp();
        let code2 = self.totp_code(&totp_secret);
        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &code2]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
                    "device",
                    "enroll",
                    "--device-id",
                    device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enroll_in,
            )
            .await;

        let root_pk_b64 = if init_identity {
            self.advance_totp();
            let code3 = self.totp_code(&totp_secret);
            let mut init_in =
                ScriptedSecretInput::from_stdin_lines([&code3, &dev_passphrase, &root_passphrase]);
            let init_json = self
                .run_cli(
                    &config_dir,
                    &[
                        "--json",
                        "identity",
                        "init",
                        "--passphrase-stdin",
                        "--root-passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut init_in,
                )
                .await;
            init_json["root_public_key_b64"]
                .as_str()
                .unwrap()
                .to_owned()
        } else {
            String::new()
        };

        Actor {
            username: username.to_owned(),
            user_id,
            device_id: device_id.to_owned(),
            config_dir,
            password,
            dev_passphrase,
            root_passphrase,
            totp_secret,
            root_pk_b64,
        }
    }

    #[allow(clippy::unused_self)]
    fn sign_commitment_with_actor(
        &self,
        actor: &Actor,
        unsigned: UnsignedBlobFreshnessCommitment,
    ) -> SignedBlobFreshnessCommitment {
        let store = SessionStore::new(actor.config_dir.clone());
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        let signed = kp
            .with_lock(|k| k.sign_blob_freshness_commitment(unsigned))
            .unwrap();
        kp.purge_now();
        signed
    }

    async fn create_signed_workspace(&self, owner: &Actor, name: &str) -> String {
        self.advance_totp();
        let code = self.totp_code(&owner.totp_secret);
        let mut ws_in = ScriptedSecretInput::from_stdin_lines([
            &code,
            &owner.dev_passphrase,
            &owner.root_passphrase,
        ]);
        let created = self
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut ws_in,
            )
            .await;
        created["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn add_signed_member(&self, owner: &Actor, ws_id: &str, target: &Actor, role: &str) {
        self.advance_totp();
        let code = self.totp_code(&owner.totp_secret);
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            &owner.dev_passphrase,
            &code,
            &owner.root_passphrase,
        ]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    ws_id,
                    "--user-id",
                    &target.user_id,
                    "--role",
                    role,
                    "--passphrase-stdin",
                    "--root-passphrase-stdin",
                    "--totp-stdin",
                    "--member-root-pk",
                    &target.root_pk_b64,
                ],
                &mut add_in,
            )
            .await;
    }

    async fn open_desktop_session(
        &self,
        actor: &Actor,
    ) -> (
        Arc<DesktopAppState>,
        Arc<SpyStorageBackend>,
        Arc<LokBridgeManager>,
        uuid::Uuid,
    ) {
        let real_backend: Arc<dyn StorageBackend> = Arc::new(
            NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
                self.sync_root.path(),
            ))
            .unwrap(),
        );
        let spy = SpyStorageBackend::wrap(real_backend);

        let state = Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: self.proxy_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8080".to_owned(),
                    config_dir: actor.config_dir.clone(),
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
            .with_storage_backend(Arc::clone(&spy) as Arc<dyn StorageBackend>),
        );

        let lok = Arc::new(LokBridgeManager::with_config(
            LokBridgeConfig {
                launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
                ..LokBridgeConfig::default()
            },
            state.sandbox_posture_manager(),
        ));

        self.advance_totp();
        let first_totp = self.totp_code(&actor.totp_secret);
        let first = state
            .login(LoginRequest {
                email: actor.username.clone(),
                password: SecretText::new(actor.password.clone()),
                totp_code: Some(SecretText::new(first_totp)),
            })
            .await
            .unwrap();
        let session = if first.status == SessionLifecycleStatus::PendingTotp {
            self.advance_totp();
            let totp = self.totp_code(&actor.totp_secret);
            state
                .verify_totp(VerifyTotpRequest {
                    code: SecretText::new(totp),
                })
                .await
                .unwrap()
        } else {
            first
        };
        assert_eq!(session.status, SessionLifecycleStatus::Authenticated);
        let _ = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new(actor.dev_passphrase.clone()),
                device_id: Some(actor.device_id.clone()),
            })
            .await
            .unwrap();
        let sid = session.session_id.unwrap();
        (state, spy, lok, sid)
    }

    fn blob_disk_path(&self, ws_id: &str, blob_id: &str) -> PathBuf {
        self.sync_root.path().join("Veil").join(ws_id).join(blob_id)
    }
}

// ---------------------------------------------------------------------------
// T1: Signed Desktop Lifecycle — Fresh Blobs, Signed Commitments, ZERO IfMatch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t1_desktop_signed_create_save_branch_b_rotate_and_crud_emit_fresh_blobs_zero_if_match() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t1", "dev_alice_s4_t1")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Lifecycle WS")
        .await;
    let (state, spy, lok, sid) = h.open_desktop_session(&alice).await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let _lok_hook = lok.attach_to_desktop_state(&state, &editor_io);

    spy.reset();
    h.counters.reset();

    // 1. Folder CRUD: create -> rename -> move -> create office doc + wiki page
    let created_dir = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Docs".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(created_dir.folder_path, "/Docs");

    let doc = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Docs".to_owned(),
            title: "Plan".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let wiki = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Docs/Notes.md".to_owned(),
            initial_content: SecretText::new("# Notes\nInitial content.\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 2. Open wiki page -> Branch B save twice (each must allocate a fresh opaque_blob_id
    //    and commit via POST .../commitment with ZERO IfMatch!)
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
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
    let doc_id = opened.document.document_session_id;
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Notes\nBranch B edit 1.\n".to_owned(),
                },
            },
        )
        .unwrap();
    let save_b1 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!save_b1.rotated);
    assert_ne!(save_b1.opaque_blob_id, wiki.opaque_blob_id);

    // 3. Branch A key rotation save (rev 2 -> rev 3, key_version 1 -> 2)
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Notes\nBranch A rotated edit.\n".to_owned(),
                },
            },
        )
        .unwrap();
    let save_a = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(save_a.rotated);
    assert_eq!(save_a.key_version, 2);
    assert_ne!(save_a.opaque_blob_id, save_b1.opaque_blob_id);

    // 4. Save conflict copy
    let _copy = save_document_as_copy_inner(
        &state,
        &editor,
        &lok,
        SaveDocumentAsCopyRequest {
            document_session_id: doc_id,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            markdown_content: None,
        },
    )
    .await
    .unwrap();

    // 5. Rename, move, and delete folder/doc + WKEK rotation
    let _ = rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Docs/Plan.docx".to_owned(),
            new_name: "PlanRenamed.docx".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let _ = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Archive".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let _ = move_workspace_item_inner(
        &state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/Docs/PlanRenamed.docx".to_owned(),
            destination_folder_path: "/Archive".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let _ = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/Archive/PlanRenamed.docx".to_owned(),
            recursive: false,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let _wkek_rot = rotate_workspace_wkek_inner(
        &state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            require_pq: false,
            confirm_revoked_signer: Some(false),
        },
    )
    .await
    .unwrap();

    // Global Story 4 invariant: ZERO WriteCondition::IfMatch or WriteCondition::Any across ALL paths!
    assert_eq!(
        spy.if_match_count(),
        0,
        "Story 4 desktop write paths must emit ZERO WriteCondition::IfMatch puts"
    );
    assert_eq!(
        spy.any_put_count(),
        0,
        "Story 4 desktop write paths must emit ZERO WriteCondition::Any puts"
    );
    assert!(spy.if_not_exists_count() >= 10);
    assert!(h.counters.commitment() >= 5);
    assert!(h.counters.manifest_commitment() >= 4);
    assert!(h.counters.rotate() >= 2);

    // Local WorkspaceStateStore persisted monotonic pins for both manifest and document!
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let ws_state = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .expect("workspace v2 state must exist");
    let manifest_pin = ws_state
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .expect("manifest commitment pin must be persisted");
    assert!(manifest_pin.highest_revision >= 6);
    assert!(manifest_pin.last_commitment_authority_seq.is_some());
    let doc_pin = ws_state
        .security_pin
        .resource_commitment_pin(&wiki.resource_id)
        .expect("document commitment pin must be persisted");
    assert_eq!(doc_pin.highest_revision, 3);
    assert_eq!(doc_pin.last_key_version, Some(2));
    let _ = doc.resource_id;
}

// ---------------------------------------------------------------------------
// T2: Tampered Document Blob & Server Rollback to Old Doc Revision Fail Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t2_desktop_tampered_doc_blob_and_stale_doc_rollback_fail_closed_before_decrypt() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t2", "dev_alice_s4_t2")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Doc Rollback WS")
        .await;
    let (state, spy, lok, sid) = h.open_desktop_session(&alice).await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let _lok_hook = lok.attach_to_desktop_state(&state, &editor_io);

    let wiki = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Secret.md".to_owned(),
            initial_content: SecretText::new("# Secret\nRevision 1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Capture the valid rev-1 key-envelope retrieval response AND preserve rev-1 ciphertext on disk.
    let captured_rev1_resp: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_rev1_resp);
    let target_res_id = wiki.resource_id.clone();
    h.set_capture(move |method, path, val| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && val.get("resource_id").and_then(Value::as_str) == Some(target_res_id.as_str())
            && val.get("current_revision").and_then(Value::as_u64) == Some(1)
        {
            *cap_clone.lock().unwrap() = Some(val.clone());
        }
    });

    let rev1_bytes = std::fs::read(h.blob_disk_path(&ws_id, &wiki.opaque_blob_id)).unwrap();
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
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
    h.clear_capture();
    let rev1_resp_json = captured_rev1_resp
        .lock()
        .unwrap()
        .clone()
        .expect("captured rev 1 retrieval response");

    // Advance document to rev 2 via Branch B save (pinning rev 2 locally).
    let doc_id = opened.document.document_session_id;
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Secret\nRevision 2\n".to_owned(),
                },
            },
        )
        .unwrap();
    let save_rev2 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // Subcase A: Tamper 1 byte of the live rev-2 ciphertext on blind storage ->
    // open_document_session, reload_document_session_inner, and force_overwrite ALL fail closed
    // with `BLOB_ROLLBACK_DETECTED` BEFORE decrypting!
    let live_path = h.blob_disk_path(&ws_id, &save_rev2.opaque_blob_id);
    let honest_rev2_bytes = std::fs::read(&live_path).unwrap();
    let mut tampered = honest_rev2_bytes.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    std::fs::write(&live_path, &tampered).unwrap();

    let err_open = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_open.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);

    let err_reload = reload_document_session_inner(
        &state,
        &editor,
        &editor_io,
        &lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: doc_id,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_reload.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);

    let err_overwrite = force_overwrite_document_session_inner(
        &state,
        &editor,
        &editor_io,
        &lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: doc_id,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
            confirm_overwrite: true,
            markdown_content: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_overwrite.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);

    // Subcase B: Restore honest rev-2 blob AND restore old rev-1 blob on disk, then MITM server
    // replays the genuinely-signed rev-1 commitment WITH a freshly re-signed server CapabilityClaims
    // matching rev 1 (passing Step 3 capability consistency and genuinely exercising Step 6 local
    // monotonic pin rollback detection)!
    std::fs::write(&live_path, &honest_rev2_bytes).unwrap();
    std::fs::write(h.blob_disk_path(&ws_id, &wiki.opaque_blob_id), &rev1_bytes).unwrap();
    let replay_res_id = wiki.resource_id.clone();
    let rev1_for_mutator = rev1_resp_json.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(replay_res_id.as_str())
        {
            for key in [
                "current_blob_id",
                "current_blob_sha256_hex",
                "prev_blob_sha256_hex",
                "current_revision",
                "commitment_signature_algorithm",
                "commitment_authority_seq",
                "commitment_signer_user_id",
                "commitment_signer_root_generation",
                "commitment_signer_roster_seq",
                "commitment_signer_device_id",
                "commitment_signature_b64",
                "commitment_pq_signature_b64",
            ] {
                if let Some(v) = rev1_for_mutator.get(key) {
                    resp[key] = v.clone();
                }
            }
            resign_capability_claim_in_retrieve_json(&cap_signer, &mut resp);
        }
        resp
    });

    let err_rollback = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_rollback.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert!(
        err_rollback.to_string().contains("regressed"),
        "Subcase B must pass Step 3 capability consistency and fail at Step 6 monotonic pin regression, got: {err_rollback}"
    );
    assert_eq!(spy.if_match_count(), 0);
}

// ---------------------------------------------------------------------------
// T3: Tampered Manifest, Manifest Rollback Replay, and H-7 404 Stripping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t3_desktop_tampered_manifest_and_manifest_rollback_fail_closed_across_browse_open_and_crud()
 {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t3", "dev_alice_s4_t3")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Manifest Rollback WS")
        .await;
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;
    spy.set_preserve_deleted_snapshot(true);

    // Create FolderA (rev 2) -> capture rev-2 manifest retrieval response + blob bytes!
    let _ = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "FolderA".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let captured_rev2_manifest: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_rev2_manifest);
    h.set_capture(move |method, path, val| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && val.get("resource_id").and_then(Value::as_str)
                == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            *cap_clone.lock().unwrap() = Some(val.clone());
        }
    });
    let listing_rev2 = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    h.clear_capture();
    let rev2_manifest_blob_id = listing_rev2.manifest_blob_id.clone();
    let rev2_manifest_resp = captured_rev2_manifest
        .lock()
        .unwrap()
        .clone()
        .expect("captured rev-2 manifest retrieval");

    // Create FolderB (advancing manifest to rev 3 & pinning rev 3 locally).
    let _ = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "FolderB".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    let listing_rev3 = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    let rev3_manifest_path = h.blob_disk_path(&ws_id, &listing_rev3.manifest_blob_id);
    let honest_rev3_bytes = std::fs::read(&rev3_manifest_path).unwrap();

    // Subcase A: Tamper 1 byte of live rev-3 manifest on storage -> browse, folder CRUD, and doc create
    // ALL fail closed with `MANIFEST_ROLLBACK_DETECTED` and ZERO puts!
    let mut tampered = honest_rev3_bytes.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(&rev3_manifest_path, &tampered).unwrap();
    spy.reset();

    let err_browse = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_browse.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);

    let err_folder = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "ShouldFail".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_folder.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);

    let err_doc = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "ShouldFailDoc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_doc.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert_eq!(spy.put_count(), 0);

    // Subcase B: Restore honest rev-3 manifest, restore archived rev-2 manifest blob on storage,
    // and MITM server replays rev-2 manifest response -> local rev-3 pin blocks rollback!
    std::fs::write(&rev3_manifest_path, &honest_rev3_bytes).unwrap();
    let rev2_bytes = spy
        .take_archived_blob(&rev2_manifest_blob_id)
        .expect("rev-2 manifest bytes archived before delete");
    std::fs::write(
        h.blob_disk_path(&ws_id, &rev2_manifest_blob_id),
        &rev2_bytes,
    )
    .unwrap();

    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str)
                == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            for key in [
                "current_blob_id",
                "current_blob_sha256_hex",
                "prev_blob_sha256_hex",
                "current_revision",
                "commitment_signature_algorithm",
                "commitment_authority_seq",
                "commitment_signer_user_id",
                "commitment_signer_root_generation",
                "commitment_signer_roster_seq",
                "commitment_signer_device_id",
                "commitment_signature_b64",
                "commitment_pq_signature_b64",
            ] {
                if let Some(v) = rev2_manifest_resp.get(key) {
                    resp[key] = v.clone();
                }
            }
            resign_capability_claim_in_retrieve_json(&cap_signer, &mut resp);
        }
        resp
    });

    let err_replay = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_replay.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert!(
        err_replay.to_string().contains("regressed"),
        "Subcase B must pass Step 3 capability consistency and fail at Step 6 monotonic pin regression, got: {err_replay}"
    );

    // Subcase C (H-7): MITM returns HTTP 404 on manifest retrieve for signed pinned workspace ->
    // MUST fail closed with `WKEK_COMMITMENT_INVALID`!
    h.set_interceptor(|method, path| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            return Some((
                StatusCode::NOT_FOUND,
                json!({
                    "error": {
                        "code": "NOT_FOUND",
                        "message": "simulated manifest 404 stripping"
                    }
                }),
            ));
        }
        None
    });
    let err_404 = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Strip404".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();
    assert_eq!(err_404.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    // Also verify H-7 manifest-404 stripping on restricted per-device document open
    // (`resolve_authoritative_manifest_path_for_open` fails closed with `WKEK_COMMITMENT_INVALID`)!
    let restricted_doc = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/RestrictedH7.md".to_owned(),
            initial_content: SecretText::new("# Restricted\nH7 test\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let retrieve_calls = Arc::new(AtomicUsize::new(0));
    let retrieve_calls_c = Arc::clone(&retrieve_calls);
    h.set_interceptor(move |method, path| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            let n = retrieve_calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            // Call 1 = restricted doc envelope retrieve (allow);
            // Call 2 = manifest retrieve in `resolve_authoritative_manifest_path_for_open` (404!).
            if n == 2 {
                return Some((
                    StatusCode::NOT_FOUND,
                    json!({
                        "error": {
                            "code": "NOT_FOUND",
                            "message": "simulated manifest 404 stripping during restricted doc open"
                        }
                    }),
                ));
            }
        }
        None
    });
    let err_restricted_404 = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: restricted_doc.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_interceptor();
    assert_eq!(retrieve_calls.load(Ordering::SeqCst), 2);
    assert_eq!(err_restricted_404.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
}

// ---------------------------------------------------------------------------
// T4: Definitive 4xx Rolls Back Staged Blob; Ambiguous 503/408/429 Preserves It
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t4_desktop_ambiguous_5xx_408_429_preserves_staged_blobs_while_definitive_4xx_rolls_back() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t4", "dev_alice_s4_t4")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "Story4 Cleanup WS").await;
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let wiki = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Cleanup.md".to_owned(),
            initial_content: SecretText::new("# Cleanup\nBase\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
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
    let doc_id = opened.document.document_session_id;
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Cleanup\nEdited\n".to_owned(),
                },
            },
        )
        .unwrap();

    // Case 1: Definitive 409 COMMITMENT_CONFLICT on Branch B commit -> MUST delete staged blob
    // and return DesktopError::Conflict (`storage_conflict` for conflict resolution banner)!
    h.set_interceptor(|method, path| {
        if method == "POST" && path.ends_with("/commitment") {
            return Some((
                StatusCode::CONFLICT,
                json!({
                    "error": {
                        "code": ERR_COMMITMENT_CONFLICT,
                        "message": "expected revision mismatch"
                    }
                }),
            ));
        }
        None
    });
    spy.reset();
    let err_409 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    h.clear_interceptor();
    assert!(matches!(err_409, DesktopError::Conflict(_)));
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        1,
        "definitive 409 COMMITMENT_CONFLICT MUST roll back uncommitted staged blob"
    );

    // Case 2: Ambiguous 503 AUDIT_ANCHORING_UNAVAILABLE, 408, and 429 -> MUST preserve staged blob!
    for (status, code) in [
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ERR_AUDIT_ANCHORING_UNAVAILABLE,
        ),
        (StatusCode::REQUEST_TIMEOUT, "REQUEST_TIMEOUT"),
        (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
    ] {
        let code_owned = code.to_owned();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({
                        "error": {
                            "code": code_owned,
                            "message": "ambiguous server outcome"
                        }
                    }),
                ));
            }
            None
        });
        spy.reset();
        let err = editor_io
            .save_document(
                &state,
                &editor,
                EditorSaveDocumentRequest {
                    document_session_id: doc_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(sid),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        h.clear_interceptor();
        assert_eq!(err.ipc_code(), code);
        assert_eq!(spy.put_count(), 1);
        assert_eq!(
            spy.delete_count(),
            0,
            "ambiguous HTTP {status} ({code}) MUST preserve staged blob"
        );
    }
    assert_eq!(spy.if_match_count(), 0);

    // Mid-save live-blob integrity verification: after 409/503/408/429 mid-save failures, the
    // previously committed live blob MUST remain untouched on blind storage AND re-opening via
    // Desktop `open_document_session` MUST succeed with exact pre-save plaintext!
    assert!(
        h.blob_disk_path(&ws_id, &wiki.opaque_blob_id).exists(),
        "previously committed live blob must remain untouched on blind storage after mid-save failures"
    );
    let reopened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let expected_base = b"# Cleanup\nBase\n";
    assert_eq!(reopened.opaque_blob_id, wiki.opaque_blob_id);
    assert_eq!(reopened.plaintext_bytes, expected_base.len() as u64);
    assert_eq!(
        reopened.plaintext_sha256,
        hex::encode(Sha256::digest(expected_base))
    );
}

// ---------------------------------------------------------------------------
// T5: Force-Overwrite Branch B After Peer Branch B Save (IPC Tag + Fresh Blob)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t5_desktop_force_overwrite_branch_b_after_peer_branch_b_save_keeps_ipc_tag_and_fresh_blob()
{
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t5", "dev_alice_s4_t5")
        .await;
    let bob = h.create_signed_actor("bob_s4_t5", "dev_bob_s4_t5").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 ForceOverwrite WS")
        .await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    let (state_a, spy_a, lok_a, sid_a) = h.open_desktop_session(&alice).await;
    let editor_a = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_a = editor_a.attach_to_desktop_state(&state_a);
    let io_a = Arc::new(EditorIoService::new());
    let _io_a = io_a.attach_to_desktop_state(&state_a);
    let _lok_hook_a = lok_a.attach_to_desktop_state(&state_a, &io_a);

    let (state_b, spy_b, _lok_b, sid_b) = h.open_desktop_session(&bob).await;
    let editor_b = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_b = editor_b.attach_to_desktop_state(&state_b);
    let io_b = Arc::new(EditorIoService::new());
    let _io_b = io_b.attach_to_desktop_state(&state_b);

    let wiki = wiki_create_page_inner(
        &state_a,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/SharedNote.md".to_owned(),
            initial_content: SecretText::new("# Shared\nV1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Both Alice and Bob open rev 1.
    let open_a = io_a
        .open_editable_document(
            &state_a,
            &editor_a,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid_a),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let open_b = io_b
        .open_editable_document(
            &state_b,
            &editor_b,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid_b),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Bob saves via Branch B (key_version stays 1, opaque_blob_id changes to a fresh random ID!).
    let _ = editor_b
        .apply_edit(
            &state_b,
            EditorApplyEditRequest {
                document_session_id: open_b.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Shared\nBob Branch B save\n".to_owned(),
                },
            },
        )
        .unwrap();
    let bob_saved = io_b
        .save_document(
            &state_b,
            &editor_b,
            EditorSaveDocumentRequest {
                document_session_id: open_b.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(sid_b),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_saved.key_version, 1);
    assert_ne!(bob_saved.opaque_blob_id, wiki.opaque_blob_id);

    // Alice edits & hits conflict on normal save, then force-overwrites -> MUST stay on Branch B
    // (`overwrite_branch == "in_place_if_match"`, `key_version == 1`), commit a fresh blob via
    // `IfNotExists` + `POST .../commitment`, and emit ZERO `IfMatch`!
    let _ = editor_a
        .apply_edit(
            &state_a,
            EditorApplyEditRequest {
                document_session_id: open_a.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Shared\nAlice wins overwrite\n".to_owned(),
                },
            },
        )
        .unwrap();
    let conflict_err = io_a
        .save_document(
            &state_a,
            &editor_a,
            EditorSaveDocumentRequest {
                document_session_id: open_a.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid_a),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(conflict_err.is_conflict());

    spy_a.reset();
    let ow = force_overwrite_document_session_inner(
        &state_a,
        &editor_a,
        &io_a,
        &lok_a,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: open_a.document.document_session_id,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
            confirm_overwrite: true,
            markdown_content: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(ow.overwrite_branch, "in_place_if_match");
    assert_eq!(ow.key_version, 1);
    assert_ne!(ow.opaque_blob_id, bob_saved.opaque_blob_id);
    assert_eq!(spy_a.if_match_count(), 0);
    assert_eq!(spy_b.if_match_count(), 0);
}

// ---------------------------------------------------------------------------
// T6: Wiki Leaf Promotion — Zero IfMatch & Crash-Safe Blob Preservation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t6_desktop_wiki_promote_leaf_crash_safe_no_if_match_and_preserves_committed_blobs_on_manifest_fail()
 {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t6", "dev_alice_s4_t6")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Wiki Promote WS")
        .await;
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;

    let leaf = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guide.md".to_owned(),
            initial_content: SecretText::new("# Guide\nParent content\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Inject storage failure on the 3rd put (Step E4 manifest staging put, AFTER Step E1 subpage put
    // and Step E3 promoted parent put + server commits have succeeded!).
    let storage_ws = StorageWsId::new(&ws_id).unwrap();
    let blobs_before = spy.list_blobs(&storage_ws).await.unwrap().len();
    spy.reset();
    spy.set_fail_puts_after(3);
    let err_promote = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guide.md".to_owned(),
            subpage_title: "PartOne".to_owned(),
            initial_content: SecretText::new("# Part One\nBody\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    spy.set_fail_puts_after(0);

    assert!(matches!(err_promote, DesktopError::Storage(_)));
    assert_eq!(
        spy.if_match_count(),
        0,
        "PromoteLeaf MUST emit ZERO WriteCondition::IfMatch puts (no in-place overwrite or compensating rollback)"
    );
    assert_eq!(
        spy.delete_count(),
        0,
        "Step E4 manifest failure MUST preserve committed subpage, promoted parent, and old parent blobs"
    );
    let blobs_after_fail = spy.list_blobs(&storage_ws).await.unwrap().len();
    assert_eq!(
        blobs_after_fail,
        blobs_before + 2,
        "both registered subpage blob and committed promoted parent blob must remain intact on storage"
    );
    let _ = leaf.resource_id;

    // Clean second promotion succeeds with ZERO IfMatch and verifies both resulting pages cleanly!
    let leaf2 = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guide2.md".to_owned(),
            initial_content: SecretText::new("# Guide 2\nClean promote\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    spy.reset();
    let promoted = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guide2.md".to_owned(),
            subpage_title: "Details".to_owned(),
            initial_content: SecretText::new("# Details\nSubpage body\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Guide2.md"));
    assert_eq!(promoted.promoted_to.as_deref(), Some("/Guide2/Readme.md"));
    assert_eq!(promoted.virtual_path, "/Guide2/Details.md");
    assert_eq!(spy.if_match_count(), 0);
    assert_eq!(spy.any_put_count(), 0);

    // Both promoted parent and new subpage open cleanly with Story 4 commitment verification!
    let opened_parent = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: leaf2.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_parent.virtual_path, "/Guide2/Readme.md");
    let opened_sub = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: promoted.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_sub.virtual_path, "/Guide2/Details.md");
}

// ---------------------------------------------------------------------------
// T7: Single-Step Fork Rejection on Read Paths AND `save_document` Fork-Laundering
//     (Branch B, Branch A, and Unpinned-Yet-Committed)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t7_single_step_fork_rejected_on_read_and_save_document() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t7", "dev_alice_s4_t7")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "Story4 Fork WS").await;
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let wiki = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ForkTarget.md".to_owned(),
            initial_content: SecretText::new("# Fork Target\nHonest Rev 1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Pin rev 1 of both doc and manifest on Alice's Desktop session.
    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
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
    let doc_id = opened.document.document_session_id;

    // --- Part A1: Single-step fork on document READ (`open_document_session`) ---
    // Craft a validly Ed25519-signed rev-2 commitment by Alice's active device for a new blob on
    // disk whose `prev_blob_sha256` does NOT chain from locally pinned rev-1 digest!
    let forked_doc_blob_id = OpaqueBlobName::random().as_str().to_owned();
    let forked_doc_bytes = b"not-even-valid-vblob-must-fail-before-decrypt".to_vec();
    std::fs::write(
        h.blob_disk_path(&ws_id, &forked_doc_blob_id),
        &forked_doc_bytes,
    )
    .unwrap();
    let forked_doc_sha: [u8; 32] = Sha256::digest(&forked_doc_bytes).into();
    let forked_doc_comm = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            key_version: 1,
            revision: 2, // pin.highest_revision + 1
            blob_id: forked_doc_blob_id.clone(),
            blob_sha256: forked_doc_sha,
            prev_blob_sha256: [0xEE; 32], // FORK: != H1
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let target_doc_res = wiki.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_doc_res.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &forked_doc_comm);
        }
        resp
    });
    let err_doc_fork = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_doc_fork.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert!(
        err_doc_fork.to_string().contains("single-step fork"),
        "expected single-step fork rejection before decryption, got: {err_doc_fork}"
    );

    // --- Part A2: Single-step fork on manifest READ (`list_workspace_entries`) ---
    let forked_man_blob_id = OpaqueBlobName::random().as_str().to_owned();
    let forked_man_bytes = b"not-even-valid-manifest-must-fail-before-decrypt".to_vec();
    std::fs::write(
        h.blob_disk_path(&ws_id, &forked_man_blob_id),
        &forked_man_bytes,
    )
    .unwrap();
    let forked_man_sha: [u8; 32] = Sha256::digest(&forked_man_bytes).into();
    let forked_man_comm = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 1,
            revision: listing.manifest_revision + 1,
            blob_id: forked_man_blob_id.clone(),
            blob_sha256: forked_man_sha,
            prev_blob_sha256: [0xDD; 32], // FORK: != pinned manifest hash
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str)
                == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &forked_man_comm);
        }
        resp
    });
    let err_man_fork = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_man_fork.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert!(
        err_man_fork.to_string().contains("single-step fork"),
        "expected manifest single-step fork rejection before decryption, got: {err_man_fork}"
    );

    // --- Part B: `save_document` (Branch B & Branch A) Fork-Laundering Regression ---
    // Compromised server returns UNCHANGED `current_blob_id` & `current_key_version = 1`, while
    // bumping `current_revision = 2` with a forged `current_blob_sha256_hex`, forked/zero
    // `prev_blob_sha256_hex`, invalid signature, and genuine server-signed `capability_claim`!
    // Desktop MUST reject with `ERR_BLOB_ROLLBACK_DETECTED` and emit ZERO forged rev-3 signatures!
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Fork Target\nAlice Honest Edit\n".to_owned(),
                },
            },
        )
        .unwrap();

    for rotate_key in [false, true] {
        let target_doc_res = wiki.resource_id.clone();
        let cap_signer = Arc::clone(&h.capability_signer);
        h.set_mutator(move |method, path, mut resp| {
            if method == "POST"
                && path == "/v1/keys/envelopes/retrieve"
                && resp.get("resource_id").and_then(Value::as_str) == Some(target_doc_res.as_str())
            {
                // Keep `current_blob_id` and `current_key_version` unchanged to pass the initial
                // out-of-band conflict check, then inject a forged rev-2 commitment!
                resp["current_revision"] = json!(2);
                resp["current_blob_sha256_hex"] = json!("ee".repeat(32));
                resp["prev_blob_sha256_hex"] = json!("dd".repeat(32));
                resp["commitment_signature_b64"] =
                    json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==");
                resign_capability_claim_in_retrieve_json(&cap_signer, &mut resp);
            }
            resp
        });
        spy.reset();
        h.counters.reset();
        let err_save = editor_io
            .save_document(
                &state,
                &editor,
                EditorSaveDocumentRequest {
                    document_session_id: doc_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(sid),
                    rotate_key,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        h.clear_mutator();
        assert_eq!(
            err_save.ipc_code(),
            ERR_BLOB_ROLLBACK_DETECTED,
            "save_document (rotate_key={rotate_key}) must reject forged/forked commitment laundering"
        );
        assert_eq!(
            h.counters.commitment(),
            0,
            "must NOT submit forged rev+2 /commitment on Branch B"
        );
        assert_eq!(
            h.counters.rotate(),
            0,
            "must NOT submit forged rev+2 /rotate on Branch A"
        );
        assert_eq!(
            spy.put_count(),
            0,
            "must NOT stage any blob after pre-commit forgery rejection"
        );
    }

    // --- Part C: Unpinned-Yet-Committed `save_document` Forged Commitment Regression ---
    // Clear the local doc commitment pin in Alice's `WorkspaceStateStore` (simulating a doc that
    // had no local committed pin when opened), then have the compromised server inject a forged
    // commitment on `retrieve` during `save_document` (unchanged `blob_id`, bogus signature,
    // matching server-signed `capability_claim`) -> Desktop MUST download `old_blob_addr`, run full
    // cryptographic `verify_fetched_blob_commitment_desktop`, and fail closed BEFORE signing!
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
    let mut ws_state = ws_store
        .load_optional_v2(&core_ws_id)
        .unwrap()
        .expect("workspace state must exist");
    ws_state
        .security_pin
        .resource_commitment_pins
        .remove(&wiki.resource_id);
    ws_store.save_v2(&core_ws_id, &ws_state).unwrap();

    let target_doc_res = wiki.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_doc_res.as_str())
        {
            resp["commitment_signature_b64"] =
                json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==");
            resign_capability_claim_in_retrieve_json(&cap_signer, &mut resp);
        }
        resp
    });
    spy.reset();
    h.counters.reset();
    let err_unpinned_forged = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(
        err_unpinned_forged.ipc_code(),
        ERR_BLOB_ROLLBACK_DETECTED,
        "unpinned-yet-committed save_document must cryptographically verify retrieved commitment before chaining"
    );
    assert_eq!(h.counters.commitment(), 0);
    assert_eq!(spy.put_count(), 0);
}

// ---------------------------------------------------------------------------
// T8: Colluding Server + `Viewer` Commitment Forgery Rejected Before Decryption
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t8_colluding_server_plus_viewer_commitment_forgery_rejected() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t8", "dev_alice_s4_t8")
        .await;
    let mallory = h
        .create_signed_actor("mallory_s4_t8", "dev_mallory_s4_t8")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Viewer Collusion WS")
        .await;
    // Enroll Mallory strictly as a `viewer` (authority_seq = 2) with an active v3 device key!
    h.add_signed_member(&alice, &ws_id, &mallory, "viewer")
        .await;

    let (state, _spy, _lok, sid) = h.open_desktop_session(&alice).await;
    let wiki = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ViewerTarget.md".to_owned(),
            initial_content: SecretText::new("# Viewer Target\nHonest\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Capture honest doc rev-1 SHA-256 and manifest SHA-256 + revision from local pins.
    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    let _ = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let ws_state = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap();
    let doc_pin = ws_state
        .security_pin
        .resource_commitment_pin(&wiki.resource_id)
        .unwrap();
    let man_pin = ws_state
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .unwrap();
    let doc_h1: [u8; 32] = hex::decode(&doc_pin.last_blob_sha256_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let man_h: [u8; 32] = hex::decode(&man_pin.last_blob_sha256_hex)
        .unwrap()
        .try_into()
        .unwrap();

    // Subcase A: Mallory (`Viewer`) signs a REAL Ed25519 `BlobFreshnessCommitment` for the doc
    // chaining off honest `doc_h1` with valid active roster coords `(1, 1)` & matching storage blob.
    let evil_doc_blob = OpaqueBlobName::random().as_str().to_owned();
    let evil_doc_bytes = b"malicious-viewer-doc-ciphertext-must-fail-before-decrypt".to_vec();
    std::fs::write(h.blob_disk_path(&ws_id, &evil_doc_blob), &evil_doc_bytes).unwrap();
    let evil_doc_sha: [u8; 32] = Sha256::digest(&evil_doc_bytes).into();
    let viewer_doc_comm = h.sign_commitment_with_actor(
        &mallory,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            key_version: 1,
            revision: doc_pin.highest_revision + 1,
            blob_id: evil_doc_blob,
            blob_sha256: evil_doc_sha,
            prev_blob_sha256: doc_h1,
            authority_seq: 2,
            signer_user_id: mallory.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: mallory.device_id.clone(),
        },
    );
    let target_doc_res = wiki.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_doc_res.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &viewer_doc_comm);
        }
        resp
    });
    let err_viewer_doc = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_viewer_doc.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert!(
        err_viewer_doc.to_string().contains("Viewer"),
        "Viewer doc forgery must be rejected specifically on non-write role check, got: {err_viewer_doc}"
    );

    // Subcase B: Mallory (`Viewer`) signs a REAL Ed25519 `BlobFreshnessCommitment` for the
    // workspace manifest chaining off honest `man_h` -> `list_workspace_entries` MUST reject!
    let evil_man_blob = OpaqueBlobName::random().as_str().to_owned();
    let evil_man_bytes = b"malicious-viewer-manifest-ciphertext-must-fail-before-decrypt".to_vec();
    std::fs::write(h.blob_disk_path(&ws_id, &evil_man_blob), &evil_man_bytes).unwrap();
    let evil_man_sha: [u8; 32] = Sha256::digest(&evil_man_bytes).into();
    let viewer_man_comm = h.sign_commitment_with_actor(
        &mallory,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 1,
            revision: listing.manifest_revision + 1,
            blob_id: evil_man_blob,
            blob_sha256: evil_man_sha,
            prev_blob_sha256: man_h,
            authority_seq: 2,
            signer_user_id: mallory.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: mallory.device_id.clone(),
        },
    );
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str)
                == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &viewer_man_comm);
        }
        resp
    });
    let err_viewer_man = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            passphrase: None,
            device_id: Some(alice.device_id),
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err_viewer_man.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert!(
        err_viewer_man.to_string().contains("Viewer"),
        "Viewer manifest forgery must be rejected specifically on non-write role check, got: {err_viewer_man}"
    );
}

// ---------------------------------------------------------------------------
// T9: Offboarded & Revoked Writer Still Verifies & Opens via `/historical-signers`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t9_offboarded_and_revoked_writer_verifies_via_historical_signers() {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s4_t9", "dev_alice_s4_t9")
        .await;
    let bob = h.create_signed_actor("bob_s4_t9", "dev_bob_s4_t9").await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Historical Signer WS")
        .await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Bob creates and saves a committed wiki document via Desktop (committing under Bob's device
    // at authority_seq = 2, signer_roster_seq = 1).
    let (state_b, _spy_b, _lok_b, sid_b) = h.open_desktop_session(&bob).await;
    let editor_b = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_b = editor_b.attach_to_desktop_state(&state_b);
    let io_b = Arc::new(EditorIoService::new());
    let _io_b = io_b.attach_to_desktop_state(&state_b);

    let bob_wiki = wiki_create_page_inner(
        &state_b,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/BobHistory.md".to_owned(),
            initial_content: SecretText::new("# Bob\nRev 1\n".to_owned()),
            passphrase: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(sid_b),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let bob_open = io_b
        .open_editable_document(
            &state_b,
            &editor_b,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: bob_wiki.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid_b),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let final_bob_text = "# Bob\nCommitted before offboarding!\n";
    let _ = editor_b
        .apply_edit(
            &state_b,
            EditorApplyEditRequest {
                document_session_id: bob_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: final_bob_text.to_owned(),
                },
            },
        )
        .unwrap();
    let bob_saved = io_b
        .save_document(
            &state_b,
            &editor_b,
            EditorSaveDocumentRequest {
                document_session_id: bob_open.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(sid_b),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_saved.key_version, 1);

    // Revoke Bob's device (roster_seq = 2 tombstones `dev_bob_s4_t9`) AND remove Bob from the
    // workspace via `workspace rotate-wkek --remove-member` (authority_seq = 3, wk_version = 2)!
    h.advance_totp();
    let rev_totp = h.totp_code(&bob.totp_secret);
    let mut rev_in = ScriptedSecretInput::from_stdin_lines([
        rev_totp.as_str(),
        bob.dev_passphrase.as_str(),
        bob.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "device",
                "revoke",
                "--device-id",
                &bob.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
                "--root-passphrase-stdin",
            ],
            &mut rev_in,
        )
        .await;

    h.advance_totp();
    let rm_totp = h.totp_code(&alice.totp_secret);
    let mut rm_in = ScriptedSecretInput::from_stdin_lines([
        alice.dev_passphrase.as_str(),
        rm_totp.as_str(),
        alice.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
                "--root-passphrase-stdin",
            ],
            &mut rm_in,
        )
        .await;

    // Alice opens a Desktop session and reads Bob's document: Desktop MUST verify Bob's historical
    // commitment via `GET /v1/workspaces/{ws}/historical-signers/{bob}/roster` anchored in
    // `WorkspaceAuthorityStatement[2].member_root_pk`, unwrap via historical WKEK `key_chain`,
    // and decrypt exact plaintext!
    let (state_a, _spy_a, _lok_a, _sid_a) = h.open_desktop_session(&alice).await;
    h.counters.reset();
    let opened_by_alice = state_a
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: bob_wiki.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(
        h.counters.historical_signers() >= 1,
        "Desktop must verify offboarded/revoked writer commitment via /historical-signers"
    );
    assert_eq!(opened_by_alice.virtual_path, "/BobHistory.md");
    assert_eq!(opened_by_alice.plaintext_bytes, final_bob_text.len() as u64);
    assert_eq!(
        opened_by_alice.plaintext_sha256,
        hex::encode(Sha256::digest(final_bob_text.as_bytes()))
    );
}

// ---------------------------------------------------------------------------
// T10: Pre-ADR-005 Legacy Uncommitted `rev > 1` Manifest Opens & Backfills Cleanly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t10_legacy_uncommitted_rev_gt_1_manifest_opens_and_backfills_cleanly() {
    let h = Story4Harness::start().await;
    // Alice starts as a pre-Story-3 legacy admin user (NO `identity init` yet!).
    let alice = h
        .create_legacy_unsigned_admin_actor("alice_s4_t10", "dev_alice_s4_t10")
        .await;

    // Create legacy unsigned workspace -> uncommitted manifest at revision 1.
    h.advance_totp();
    let ws_code = h.totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([ws_code.as_str(), alice.dev_passphrase.as_str()]);
    let ws_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Legacy Uncommitted WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await;
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Assign legacy `owner` RBAC role (pre-Story-3 flow, matching CLI t06).
    {
        let store = SessionStore::new(alice.config_dir.clone());
        let alice_sess = store.load_for_server(&h.proxy_url).unwrap();
        let dev_id = DeviceId::new(&alice.device_id).unwrap();
        let dev_ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            dev_ks
                .unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        let mut api = VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock());
        api.set_dpop_signer(dev_id, kp.clone());
        h.advance_totp();
        let st_code = h.totp_code(&alice.totp_secret);
        let st_resp = api
            .totp_verify(&alice_sess.access_token, &SecretText::new(&st_code))
            .await
            .unwrap();
        api.assign_workspace_role(
            &alice_sess.access_token,
            Some(&st_resp.step_up_token),
            &ws_core,
            &UserId::new(&alice.user_id).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        kp.purge_now();
    }

    // Open Desktop session on legacy unsigned workspace and advance manifest to revision 5 via
    // 4 folder creations (remaining uncommitted: `current_blob_sha256 IS NULL`).
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;
    for idx in 1..=4 {
        let _ = create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("LegacyDir{idx}"),
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    }

    // Confirm server row has `current_blob_sha256 IS NULL` and emits BOTH `current_blob_sha256_hex: null`
    // AND `current_revision: null` (never default `Some(1)`), while encrypted manifest has rev == 5!
    let raw_rec = h
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .expect("manifest resource must exist");
    assert!(raw_rec.current_blob_sha256.is_none());

    let captured_uncommitted: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_uncommitted);
    h.set_capture(move |method, path, val| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && val.get("resource_id").and_then(Value::as_str)
                == Some(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            *cap_clone.lock().unwrap() = Some(val.clone());
        }
    });
    let pre_upgrade_listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    h.clear_capture();
    assert_eq!(pre_upgrade_listing.manifest_revision, 5);
    let uncommitted_resp = captured_uncommitted
        .lock()
        .unwrap()
        .clone()
        .expect("captured uncommitted manifest retrieve");
    assert!(uncommitted_resp["current_blob_sha256_hex"].is_null());
    assert!(uncommitted_resp["current_revision"].is_null());
    assert!(uncommitted_resp["capability_claim"]["claims"]["current_blob_sha256_hex"].is_null());
    assert!(uncommitted_resp["capability_claim"]["claims"]["current_revision"].is_null());

    // Now Alice initializes signed identity & publishes genesis WorkspaceAuthorityStatement[1]
    // (`genesis_wk_version = 2`), upgrading the workspace while the manifest row remains a
    // pre-ADR-005 uncommitted `rev == 5` row!
    h.advance_totp();
    let id_code = h.totp_code(&alice.totp_secret);
    let mut id_in = ScriptedSecretInput::from_stdin_lines([
        id_code.as_str(),
        alice.dev_passphrase.as_str(),
        alice.root_passphrase.as_str(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut id_in,
        )
        .await;

    let store = SessionStore::new(alice.config_dir.clone());
    let alice_uid = UserId::new(&alice.user_id).unwrap();
    let root_ks =
        EncryptedAccountRootKeystore::load(&store.root_keystore_path(&alice_uid)).unwrap();
    let rpk = root_ks.root_verifying_key().unwrap();
    let reg = PurgeRegistry::new();
    let auth1 = root_ks
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |sk| {
                sign_workspace_authority_statement(
                    UnsignedWorkspaceAuthorityStatement {
                        workspace_id: ws_id.clone(),
                        authority_seq: 1,
                        genesis_wk_version: 2,
                        prev_hash: [0u8; 32],
                        issued_at: h.clock.now().timestamp(),
                        members: vec![WorkspaceAuthorityMember {
                            user_id: alice.user_id.clone(),
                            role: WorkspaceAuthorityRole::Owner,
                            member_root_pk: rpk.as_bytes().to_vec(),
                        }],
                        signer_user_id: alice.user_id.clone(),
                    },
                    sk,
                )
                .map_err(CliError::from)
            },
        )
        .unwrap();

    let alice_sess = store.load_for_server(&h.proxy_url).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let dev_ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let kp = reg.register_secret(
        dev_ks
            .unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    let mut api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    api.set_dpop_signer(dev_id, kp.clone());
    h.advance_totp();
    let st_code = h.totp_code(&alice.totp_secret);
    let st_resp = api
        .totp_verify(&alice_sess.access_token, &SecretText::new(&st_code))
        .await
        .unwrap();
    let _ = api
        .append_workspace_authority(
            &alice_sess.access_token,
            Some(&st_resp.step_up_token),
            &ws_core,
            &WorkspaceAuthorityStatementInputDto::from_statement(&auth1),
        )
        .await
        .unwrap();
    kp.purge_now();

    // 1. Desktop `list_workspace_entries` MUST open the uncommitted `rev == 5` manifest cleanly
    //    without false `MANIFEST_ROLLBACK_DETECTED` lockout!
    let signed_pre_backfill = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(signed_pre_backfill.manifest_revision, 5);
    assert!(
        signed_pre_backfill
            .folders
            .contains(&"/LegacyDir4".to_owned())
    );

    // 2. Desktop `rotate_workspace_wkek_inner` exits the pre-commitment migration window
    //    (wk_version 1 -> 2) AND atomically performs the one-time legacy backfill on the server
    //    manifest row (`prev_blob_sha256 == [0u8; 32]`, `current_revision == 6`, valid signature,
    //    ZERO `WriteCondition::IfMatch`)!
    spy.reset();
    let rotated = rotate_workspace_wkek_inner(
        &state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            require_pq: false,
            confirm_revoked_signer: Some(false),
        },
    )
    .await
    .unwrap();
    assert_eq!(rotated.previous_wk_version, 1);
    assert_eq!(rotated.new_wk_version, 2);
    assert_eq!(
        spy.if_match_count(),
        0,
        "legacy manifest backfill must use ZERO WriteCondition::IfMatch puts"
    );
    assert_eq!(spy.any_put_count(), 0);

    let backfilled_rec = h
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .expect("backfilled manifest resource must exist");
    assert_eq!(backfilled_rec.current_revision, 6);
    assert_eq!(
        backfilled_rec.prev_blob_sha256,
        Some([0u8; 32]),
        "one-time legacy backfill MUST set prev_blob_sha256 = [0u8; 32]"
    );
    let sha_rev6 = backfilled_rec
        .current_blob_sha256
        .expect("current_blob_sha256 must be populated after backfill");
    assert_eq!(backfilled_rec.commitment_authority_seq, Some(1));
    assert!(backfilled_rec.commitment_signature.is_some());

    // Local WorkspaceStateStore v2 manifest pin updated to highest_revision == 6 & committed!
    let ws_store = WorkspaceStateStore::from_session_store(&store);
    let ws_state_rev6 = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .expect("workspace state must exist");
    let manifest_pin_rev6 = ws_state_rev6
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .expect("manifest pin must be persisted after backfill");
    assert_eq!(manifest_pin_rev6.highest_revision, 6);
    assert_eq!(manifest_pin_rev6.last_commitment_authority_seq, Some(1));

    // 3. Subsequent Desktop manifest write (`create_workspace_folder_inner`) chains normally from
    //    rev 6 -> rev 7 (`prev_blob_sha256 == sha_rev6`, ZERO `IfMatch`), advancing local pin to 7!
    let captured_commit_resp: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let commit_cap = Arc::clone(&captured_commit_resp);
    h.set_capture(move |method, path, val| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
        {
            *commit_cap.lock().unwrap() = Some(val.clone());
        }
    });
    spy.reset();
    let backfilled_dir = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "BackfilledFolder".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    h.clear_capture();
    assert_eq!(backfilled_dir.folder_path, "/BackfilledFolder");
    assert_eq!(backfilled_dir.manifest_revision, 7);
    assert_eq!(spy.if_match_count(), 0);
    assert_eq!(spy.any_put_count(), 0);

    let commit_json = captured_commit_resp
        .lock()
        .unwrap()
        .clone()
        .expect("captured post-backfill manifest /commitment response");
    assert_eq!(commit_json["current_revision"].as_u64(), Some(7));
    assert_eq!(
        commit_json["prev_blob_sha256_hex"].as_str(),
        Some(hex::encode(sha_rev6).as_str()),
        "post-backfill manifest write MUST chain prev_blob_sha256 from backfilled rev-6 digest"
    );
    assert_eq!(commit_json["commitment_authority_seq"].as_u64(), Some(1));
    assert!(
        commit_json["commitment_signature_b64"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let ws_state_rev7 = ws_store
        .load_optional_v2(&ws_core)
        .unwrap()
        .expect("workspace state must exist");
    let manifest_pin_rev7 = ws_state_rev7
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .expect("manifest pin must advance to rev 7");
    assert_eq!(manifest_pin_rev7.highest_revision, 7);
    assert_eq!(manifest_pin_rev7.last_commitment_authority_seq, Some(1));

    // Subsequent Desktop browse verifies the newly committed rev-7 manifest cleanly!
    let post_backfill = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            passphrase: None,
            device_id: Some(alice.device_id),
        })
        .await
        .unwrap();
    assert_eq!(post_backfill.manifest_revision, 7);
    assert!(
        post_backfill
            .folders
            .contains(&"/BackfilledFolder".to_owned())
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn round1_m9_promote_leaf_step_e4_failure_recovers_cleanly_on_retry_and_h6_require_commitments()
 {
    let h = Story4Harness::start().await;
    let alice = h
        .create_signed_actor("alice_r1_m9", "dev_alice_r1_m9")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Story4 Round1 M9 WS")
        .await;
    let (state, spy, _lok, sid) = h.open_desktop_session(&alice).await;

    // 1. Create a leaf wiki page `/Guide.md`.
    let leaf = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guide.md".to_owned(),
            initial_content: SecretText::new("# Guide\nOriginal leaf body\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 2. Inject a single transient 503 failure strictly on Step E4 (manifest `/commitment` CAS)
    //    AFTER Step E2 (subpage create) and Step E3 (parent `/commitment` CAS) have BOTH committed!
    let fail_once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fail_clone = Arc::clone(&fail_once);
    h.set_interceptor(move |method, path| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
            && fail_clone.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Some((
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": {
                        "code": "SERVICE_UNAVAILABLE",
                        "message": "simulated transient Step E4 manifest commit failure"
                    }
                }),
            ));
        }
        None
    });

    let first_err = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guide.md".to_owned(),
            subpage_title: "Part 1".to_owned(),
            initial_content: SecretText::new("# Part 1\nSubpage body\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect_err("Step E4 injected 503 must fail the first promotion attempt");
    h.clear_interceptor();
    let _ = first_err;

    // 3. M-9: Retry `wiki_create_subpage_inner` on `/Guide.md`!
    //    Even though Step E3 already advanced `parent_resource_id.current_blob_id` on veil-server
    //    ahead of `manifest.entries["/Guide.md"]`, retry MUST reconcile cleanly (ZERO permanent wedge),
    //    verify the live committed parent blob, and complete promotion into `/Guide/Readme.md` + `/Guide/Part 1.md`!
    spy.reset();
    let promoted = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guide.md".to_owned(),
            subpage_title: "Part 1".to_owned(),
            initial_content: SecretText::new("# Part 1\nRetried subpage body\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect(
        "M-9: retrying leaf promotion after Step E4 failure MUST reconcile cleanly and succeed",
    );
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Guide.md"));
    assert_eq!(promoted.promoted_to.as_deref(), Some("/Guide/Readme.md"));
    assert_eq!(
        promoted.promoted_resource_id.as_deref(),
        Some(leaf.resource_id.as_str())
    );
    assert_eq!(spy.if_match_count(), 0);

    // 4. H-6: Verify `DesktopRuntimeConfig` parses `VEIL_REQUIRE_BLOB_COMMITMENTS=true` cleanly
    //    and rejects invalid boolean values fail-closed!
    let tmp = tempfile::tempdir().unwrap();
    let cfg_true = veil_desktop::DesktopRuntimeConfig::from_env_lookup(
        |k| match k {
            "VEIL_REQUIRE_BLOB_COMMITMENTS" => Some("true".to_owned()),
            _ => None,
        },
        tmp.path().join("cfg1"),
    )
    .unwrap();
    assert!(cfg_true.require_blob_commitments);
    let cfg_bad = veil_desktop::DesktopRuntimeConfig::from_env_lookup(
        |k| match k {
            "VEIL_REQUIRE_BLOB_COMMITMENTS" => Some("maybe".to_owned()),
            _ => None,
        },
        tmp.path().join("cfg2"),
    );
    assert!(cfg_bad.is_err());
}
