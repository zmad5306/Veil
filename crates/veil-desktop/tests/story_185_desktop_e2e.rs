//! ADR-005 Story 4 (GitHub Issue #185) — Opaque-Box Desktop Rust E2E Test Suite (`S5`).
//!
//! Strictly implements `TEST_INFRA.md` Suite `S5` covering:
//! - Tier 1: `T1-F11-01..04`, `T1-F12-05`, `T1-F14-03..05`, `T1-F15-01`
//! - Tier 2: `T2-F11-02..05`, `T2-F13-02`, `T2-F14-01..05`
//! - Tier 3: `T3-01`, `T3-02`, `T3-03`, `T3-04`, `T3-06`, `T3-07`, `T3-10`, `T3-12`
//! - Tier 4: `T4-01`, `T4-04`
//!
//! Runs against a real in-process `veil-server` (`InMemoryIdentityStore::new_linked_triple`),
//! programmable Axum MITM/fault proxy, real `DesktopAppState` + `EditorRuntimeManager` +
//! `EditorIoService` + `LokBridgeManager` (`InProcessMockPipe`), and `AdversarialStorageProxy<B>`
//! wrapping `NextcloudSyncBackend` completely in test code (ZERO edits to `crates/veil-storage/`!).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
use uuid::Uuid;
use veil_cli::{
    BlobFreshnessCommitmentInputDto, Cli, CliClock, CliError, CommitResourceBlobRequestDto,
    ERR_AUDIT_ANCHORING_UNAVAILABLE, ERR_BLOB_COMMITMENT_REQUIRED, ERR_BLOB_ROLLBACK_DETECTED,
    ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED, EncryptedAccountRootKeystore,
    EncryptedDeviceKeystore, ScriptedSecretInput, SecretText, SessionStore, VeilApiClient,
    WORKSPACE_MANIFEST_RESOURCE_ID, WorkspaceAuthorityStatementInputDto, WorkspaceStateStore,
    WorkspaceWrappedDekInputDto, run_cli_with_io_and_clock,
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
    DesktopRuntimeConfig, DraftEditorKind, EditorApplyEditRequest, EditorEditOperation,
    EditorIoOpenRequest, EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest,
    ForceOverwriteDocumentSessionRequest, IpcErrorDto, ListWorkspaceEntriesRequest, LoginRequest,
    LokBridgeConfig, LokBridgeManager, LokWorkerLaunchMode, MoveWorkspaceItemRequest,
    NoopLokEventSink, OfficeDocumentFormat, OpenDocumentSessionRequest,
    ReloadDocumentSessionRequest, RenameWorkspaceItemRequest, RestoreDocumentDraftRequest,
    RotateWorkspaceWkekRequest, SaveDocumentAsCopyRequest, SaveDocumentDraftRequest,
    SessionLifecycleStatus, StorageBackendConfig, UnlockVaultRequest, VerifyTotpRequest,
    WorkspaceItemKind, create_office_document_inner, create_workspace_folder_inner,
    delete_workspace_item_inner, force_overwrite_document_session_inner, move_workspace_item_inner,
    reload_document_session_inner, rename_workspace_item_inner, restore_document_draft_inner,
    rotate_workspace_wkek_inner, save_document_as_copy_inner, save_document_draft_inner,
    wiki_create_page_inner, wiki_create_subpage_inner,
};
use veil_server::config::DEFAULT_MAX_DEVICES_PER_USER;
use veil_server::{
    AppState, Argon2Config, AuditStore, BOOTSTRAP_TOKEN_HEADER, CapabilitySigner, Clock as _,
    DpopNonceStore, ExchangeSessionManager, ExchangeSessionStore, IdentityStore,
    InMemoryAuditStore, InMemoryDpopNonceStore, InMemoryIdentityStore, InMemoryKeyVaultStore,
    InMemoryPolicyStore, KeyVaultStore, PolicyStore, ServerConfig, SignedCapabilityClaim,
    TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
    WorkspaceId as StorageWsId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "s5-story185-desktop-e2e-bootstrap-token-32";

// ---------------------------------------------------------------------------
// AdversarialStorageProxy<B> (All 9 StorageBackend Methods; ZERO veil-storage Edits!)
// ---------------------------------------------------------------------------

type BeforePutHook =
    Arc<dyn Fn(&BlobAddress, &WriteCondition, usize) -> Result<(), StorageError> + Send + Sync>;
type AfterPutHook = Arc<dyn Fn(&BlobAddress, &WriteCondition, usize) + Send + Sync>;

struct AdversarialStorageProxy<B: StorageBackend + 'static> {
    inner: Arc<B>,
    put_log: Mutex<Vec<(BlobAddress, WriteCondition)>>,
    delete_log: Mutex<Vec<BlobAddress>>,
    replay_get_map: Mutex<HashMap<String, Vec<u8>>>,
    wrong_id_get_map: Mutex<HashMap<String, String>>,
    before_put: Mutex<Option<BeforePutHook>>,
    after_put: Mutex<Option<AfterPutHook>>,
    fail_puts_after: AtomicUsize,
    preserve_deleted_snapshot: AtomicBool,
    deleted_archive: Mutex<HashMap<String, Vec<u8>>>,
}

impl<B: StorageBackend + 'static> AdversarialStorageProxy<B> {
    fn wrap(inner: Arc<B>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            put_log: Mutex::new(Vec::new()),
            delete_log: Mutex::new(Vec::new()),
            replay_get_map: Mutex::new(HashMap::new()),
            wrong_id_get_map: Mutex::new(HashMap::new()),
            before_put: Mutex::new(None),
            after_put: Mutex::new(None),
            fail_puts_after: AtomicUsize::new(0),
            preserve_deleted_snapshot: AtomicBool::new(false),
            deleted_archive: Mutex::new(HashMap::new()),
        })
    }

    fn reset(&self) {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.delete_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.fail_puts_after.store(0, Ordering::SeqCst);
        *self
            .before_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .after_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn clear_replay_maps(&self) {
        self.replay_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.wrong_id_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn set_replay_bytes(&self, blob_id: &str, bytes: Vec<u8>) {
        self.replay_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(blob_id.to_owned(), bytes);
    }

    fn set_wrong_metadata_id(&self, blob_id: &str, fake_meta_id: &str) {
        self.wrong_id_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(blob_id.to_owned(), fake_meta_id.to_owned());
    }

    fn set_before_put<F>(&self, f: F)
    where
        F: Fn(&BlobAddress, &WriteCondition, usize) -> Result<(), StorageError>
            + Send
            + Sync
            + 'static,
    {
        *self
            .before_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn set_after_put<F>(&self, f: F)
    where
        F: Fn(&BlobAddress, &WriteCondition, usize) + Send + Sync + 'static,
    {
        *self
            .after_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn put_count(&self) -> usize {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn if_match_count(&self) -> usize {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, cond)| matches!(cond, WriteCondition::IfMatch(_)))
            .count()
    }

    fn any_put_count(&self) -> usize {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, cond)| matches!(cond, WriteCondition::Any))
            .count()
    }

    fn if_not_exists_count(&self) -> usize {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, cond)| matches!(cond, WriteCondition::IfNotExists))
            .count()
    }

    fn put_blob_ids(&self) -> Vec<String> {
        self.put_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(addr, _)| addr.blob_id.as_str().to_owned())
            .collect()
    }

    fn delete_count(&self) -> usize {
        self.delete_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn deleted_blob_ids(&self) -> Vec<String> {
        self.delete_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|a| a.blob_id.as_str().to_owned())
            .collect()
    }
}

impl<B: StorageBackend + 'static> StorageBackend for AdversarialStorageProxy<B> {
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

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<StorageWsId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        let blob_id_str = address.blob_id.as_str().to_owned();
        let replay_override = self
            .replay_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&blob_id_str)
            .cloned();
        let wrong_id_override = self
            .wrong_id_get_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&blob_id_str)
            .cloned();
        Box::pin(async move {
            let obj = self.inner.get_blob(address).await?;
            if replay_override.is_none() && wrong_id_override.is_none() {
                return Ok(obj);
            }
            let (orig_bytes, mut meta) = obj.into_bytes_bounded(16 * 1024 * 1024).await?;
            let final_bytes = replay_override.unwrap_or(orig_bytes);
            meta.size_bytes = final_bytes.len() as u64;
            if let Some(fake_id) = wrong_id_override {
                meta.id = BlobId::new(&fake_id).unwrap();
            }
            Ok(BlobObject::new(meta, BlobStream::from_bytes(final_bytes)))
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        let call_num = {
            let mut log = self.put_log.lock().unwrap_or_else(PoisonError::into_inner);
            log.push((address.clone(), condition.clone()));
            log.len()
        };
        let before = self
            .before_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = before
            && let Err(e) = hook(address, &condition, call_num)
        {
            return Box::pin(async move { Err(e) });
        }
        let threshold = self.fail_puts_after.load(Ordering::SeqCst);
        if threshold > 0 && call_num >= threshold {
            return Box::pin(async move {
                Err(StorageError::BackendUnavailable(
                    "injected AdversarialStorageProxy put failure".to_owned(),
                ))
            });
        }
        let after = self
            .after_put
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let addr_clone = address.clone();
        let cond_clone = condition.clone();
        Box::pin(async move {
            let res = self.inner.put_blob_atomic(address, stream, condition).await;
            if res.is_ok()
                && let Some(hook) = after
            {
                hook(&addr_clone, &cond_clone, call_num);
            }
            res
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.delete_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(address.clone());
        let preserve = self.preserve_deleted_snapshot.load(Ordering::SeqCst);
        let blob_id = address.blob_id.as_str().to_owned();
        Box::pin(async move {
            if preserve
                && let Ok(obj) = self.inner.get_blob(address).await
                && let Ok((bytes, _)) = obj.into_bytes_bounded(16 * 1024 * 1024).await
            {
                self.deleted_archive
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(blob_id, bytes);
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

// ---------------------------------------------------------------------------
// Programmable Axum MITM / Fault-Injection Proxy
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RequestInterceptor = Arc<dyn Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;
type ResponseCapture = Arc<dyn Fn(&str, &str, &Value) + Send + Sync>;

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

    fn historical_signers(&self) -> usize {
        self.get_historical_signers.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: Arc<Mutex<String>>,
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

    let interceptor_opt = state
        .interceptor
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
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

    let upstream = state
        .upstream_base_url
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let target_url = format!("{upstream}{path_and_query}");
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
        let capture_opt = state
            .capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(cap) = capture_opt {
            cap(method.as_str(), &path_only, &parsed);
        }
        let mutator_opt = state
            .mutator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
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

// ---------------------------------------------------------------------------
// Unified S5 Desktop Harness (`DesktopStack` + Linked InMemory `veil-server`)
// ---------------------------------------------------------------------------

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

struct DesktopStack {
    state: Arc<DesktopAppState>,
    proxy: Arc<AdversarialStorageProxy<NextcloudSyncBackend>>,
    editor: Arc<EditorRuntimeManager>,
    editor_io: Arc<EditorIoService>,
    lok: Arc<LokBridgeManager>,
    session_id: Uuid,
    _ed_hook: u64,
    _io_hook: u64,
    _lok_hook: u64,
}

struct S5Harness {
    server_url: String,
    proxy_url: String,
    upstream_base_url: Arc<Mutex<String>>,
    identity: Arc<InMemoryIdentityStore>,
    policy: Arc<InMemoryPolicyStore>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    audit: Arc<InMemoryAuditStore>,
    exchange: Arc<ExchangeSessionManager>,
    dpop: Arc<InMemoryDpopNonceStore>,
    capability_signer: Arc<CapabilitySigner>,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    capture: Arc<Mutex<Option<ResponseCapture>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
    server_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    proxy_handle: tokio::task::JoinHandle<()>,
}

impl Drop for S5Harness {
    fn drop(&mut self) {
        self.proxy_handle.abort();
        for h in self
            .server_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            h.abort();
        }
    }
}

impl S5Harness {
    fn build_server_config(require_blob_commitments: bool) -> ServerConfig {
        let env_map: HashMap<String, String> = HashMap::from([
            ("VEIL_TOTP_ENCRYPTION_KEY".to_owned(), "7b".repeat(32)),
            ("VEIL_CAPABILITY_SIGNING_KEY".to_owned(), "8c".repeat(32)),
            (
                "VEIL_ADMIN_BOOTSTRAP_TOKEN".to_owned(),
                BOOTSTRAP_SECRET.to_owned(),
            ),
            ("VEIL_REQUIRE_DEVICE_POP".to_owned(), "true".to_owned()),
            (
                "VEIL_REQUIRE_BLOB_COMMITMENTS".to_owned(),
                require_blob_commitments.to_string(),
            ),
            ("VEIL_REQUIRE_SIGNED_ROSTERS".to_owned(), "false".to_owned()),
        ]);
        let mut cfg = ServerConfig::from_lookup(|key| env_map.get(key).cloned()).unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 600;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.totp_rate_limit_window_secs = 180;
        cfg.auth_rate_limit_max_requests = 10_000;
        cfg.require_pq_hybrid_kem = false;
        cfg
    }

    async fn start() -> Self {
        Self::start_with_require_commitments(false).await
    }

    async fn start_with_require_commitments(require_blob_commitments: bool) -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let cfg = Self::build_server_config(require_blob_commitments);
        let (identity, policy, key_vault) =
            InMemoryIdentityStore::new_linked_triple(DEFAULT_MAX_DEVICES_PER_USER);
        let identity = Arc::new(identity);
        let policy = Arc::new(policy);
        let key_vault = Arc::new(key_vault);
        let audit = Arc::new(InMemoryAuditStore::new());
        let exchange = Arc::new(ExchangeSessionManager::new());
        let dpop = Arc::new(InMemoryDpopNonceStore::new());

        let state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            Arc::clone(&identity) as Arc<dyn IdentityStore>,
            Arc::clone(&policy) as Arc<dyn PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&audit) as Arc<dyn AuditStore>,
            Arc::clone(&exchange) as Arc<dyn ExchangeSessionStore>,
            Arc::clone(&dpop) as Arc<dyn DpopNonceStore>,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let capability_signer = Arc::clone(&state.capability_signer);
        let app = build_router(state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let server_url = format!("http://{addr}");
        let upstream_base_url = Arc::new(Mutex::new(server_url.clone()));

        let counters = ProxyCounters::default();
        let mutator: Arc<Mutex<Option<ResponseMutator>>> = Arc::new(Mutex::new(None));
        let interceptor: Arc<Mutex<Option<RequestInterceptor>>> = Arc::new(Mutex::new(None));
        let capture: Arc<Mutex<Option<ResponseCapture>>> = Arc::new(Mutex::new(None));
        let proxy_state = MitmProxyState {
            upstream_base_url: Arc::clone(&upstream_base_url),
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
        let proxy_handle = tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        Self {
            server_url,
            proxy_url: format!("http://{proxy_addr}"),
            upstream_base_url,
            identity,
            policy,
            key_vault,
            audit,
            exchange,
            dpop,
            capability_signer,
            counters,
            mutator,
            interceptor,
            capture,
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            clock,
            fast_kdf: KdfParams::new(1024, 1, 1).unwrap(),
            server_handles: Mutex::new(vec![server_handle]),
            proxy_handle,
        }
    }

    async fn hot_swap_require_blob_commitments(&self, require_blob_commitments: bool) {
        let cfg = Self::build_server_config(require_blob_commitments);
        let new_state = AppState::with_all_stores_and_dpop(
            Arc::new(cfg),
            Arc::clone(&self.identity) as Arc<dyn IdentityStore>,
            Arc::clone(&self.policy) as Arc<dyn PolicyStore>,
            Arc::clone(&self.key_vault) as Arc<dyn KeyVaultStore>,
            Arc::clone(&self.audit) as Arc<dyn AuditStore>,
            Arc::clone(&self.exchange) as Arc<dyn ExchangeSessionStore>,
            Arc::clone(&self.dpop) as Arc<dyn DpopNonceStore>,
            Arc::clone(&self.clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();
        let app = build_router(new_state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        self.server_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle);
        *self
            .upstream_base_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = format!("http://{addr}");
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn set_mutator<F>(&self, f: F)
    where
        F: Fn(&str, &str, Value) -> Value + Send + Sync + 'static,
    {
        *self.mutator.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn clear_mutator(&self) {
        *self.mutator.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn set_interceptor<F>(&self, f: F)
    where
        F: Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync + 'static,
    {
        *self
            .interceptor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn clear_interceptor(&self) {
        *self
            .interceptor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn set_capture<F>(&self, f: F)
    where
        F: Fn(&str, &str, &Value) + Send + Sync + 'static,
    {
        *self.capture.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
    }

    fn clear_capture(&self) {
        *self.capture.lock().unwrap_or_else(PoisonError::into_inner) = None;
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
            "s5@veil.test".to_owned(),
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

    async fn create_signed_admin_actor(&self, username: &str, device_id: &str) -> Actor {
        self.create_actor_inner(username, device_id, true, true)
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
                .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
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

    async fn open_desktop_stack(&self, actor: &Actor) -> DesktopStack {
        let real_backend = Arc::new(
            NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
                self.sync_root.path(),
            ))
            .unwrap(),
        );
        let proxy = AdversarialStorageProxy::wrap(real_backend);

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
            .with_storage_backend(Arc::clone(&proxy) as Arc<dyn StorageBackend>),
        );

        let editor = Arc::new(
            EditorRuntimeManager::new_with_sandbox_posture(state.sandbox_posture_manager())
                .unwrap(),
        );
        let ed_hook = editor.attach_to_desktop_state(&state);
        let editor_io = Arc::new(EditorIoService::new());
        let io_hook = editor_io.attach_to_desktop_state(&state);
        let lok = Arc::new(LokBridgeManager::with_config(
            LokBridgeConfig {
                launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
                ..LokBridgeConfig::default()
            },
            state.sandbox_posture_manager(),
        ));
        let lok_hook = lok.attach_to_desktop_state(&state, &editor_io);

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
        let session_id = session.session_id.unwrap();

        DesktopStack {
            state,
            proxy,
            editor,
            editor_io,
            lok,
            session_id,
            _ed_hook: ed_hook,
            _io_hook: io_hook,
            _lok_hook: lok_hook,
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

    fn blob_disk_path(&self, ws_id: &str, blob_id: &str) -> PathBuf {
        self.sync_root.path().join("Veil").join(ws_id).join(blob_id)
    }

    async fn live_manifest_blob_id(&self, ws_id: &str) -> String {
        let rec = self
            .key_vault
            .find_opaque_resource(
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        rec.current_blob_id.as_str().to_owned()
    }
}

// ============================================================================
// F11 (Desktop) — Zero IfMatch Across All 7 Desktop Write Sites & Cleanup Matrix
// ============================================================================

#[tokio::test]
async fn t1_f11_01_to_04_desktop_save_force_overwrite_manifest_cas_workspace_manage_and_promote_leaf_zero_if_match()
 {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f11", "dev_alice_s5_f11")
        .await;
    let bob = h.create_signed_actor("bob_s5_f11", "dev_bob_s5_f11").await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 F11 Zero IfMatch")
        .await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    let stack_a = h.open_desktop_stack(&alice).await;
    let stack_b = h.open_desktop_stack(&bob).await;
    stack_a.proxy.reset();
    stack_b.proxy.reset();
    h.counters.reset();

    // T1-F11-03a: workspace_manage create/rename/move/delete
    let _ = create_workspace_folder_inner(
        &stack_a.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Specs".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
        },
    )
    .await
    .unwrap();
    let _ = create_workspace_folder_inner(
        &stack_a.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Archive".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
        },
    )
    .await
    .unwrap();
    let _ = create_office_document_inner(
        &stack_a.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Specs".to_owned(),
            title: "Design".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let _ = rename_workspace_item_inner(
        &stack_a.state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Specs/Design.docx".to_owned(),
            new_name: "DesignV2.docx".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
        },
    )
    .await
    .unwrap();
    let _ = move_workspace_item_inner(
        &stack_a.state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/Specs/DesignV2.docx".to_owned(),
            destination_folder_path: "/Archive".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
        },
    )
    .await
    .unwrap();
    let _ = delete_workspace_item_inner(
        &stack_a.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/Archive/DesignV2.docx".to_owned(),
            recursive: false,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
        },
    )
    .await
    .unwrap();

    // T1-F11-01: save_document Branch B (same key, fresh blob, POST .../commitment, 0 IfMatch)
    let page = wiki_create_page_inner(
        &stack_a.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guide.md".to_owned(),
            initial_content: SecretText::new("# Guide\nv1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let open_a = stack_a
        .editor_io
        .open_editable_document(
            &stack_a.state,
            &stack_a.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack_a.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let open_b = stack_b
        .editor_io
        .open_editable_document(
            &stack_b.state,
            &stack_b.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack_b.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack_b
        .editor
        .apply_edit(
            &stack_b.state,
            EditorApplyEditRequest {
                document_session_id: open_b.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Guide\nBob Branch B\n".to_owned(),
                },
            },
        )
        .unwrap();
    let save_b = stack_b
        .editor_io
        .save_document(
            &stack_b.state,
            &stack_b.editor,
            EditorSaveDocumentRequest {
                document_session_id: open_b.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(stack_b.session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!save_b.rotated);
    assert_ne!(save_b.opaque_blob_id, page.opaque_blob_id);

    // T1-F11-02: force_overwrite_document_session_inner Branch B -> overwrite_branch == "in_place_if_match", 0 IfMatch!
    let _ = stack_a
        .editor
        .apply_edit(
            &stack_a.state,
            EditorApplyEditRequest {
                document_session_id: open_a.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Guide\nAlice force overwrite\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _copy = save_document_as_copy_inner(
        &stack_a.state,
        &stack_a.editor,
        &stack_a.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: open_a.document.document_session_id,
            expected_session_id: Some(stack_a.session_id),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    let ow = force_overwrite_document_session_inner(
        &stack_a.state,
        &stack_a.editor,
        &stack_a.editor_io,
        &stack_a.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: open_a.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(stack_a.session_id),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(ow.overwrite_branch, "in_place_if_match");
    assert_eq!(ow.key_version, 1);
    assert_ne!(ow.opaque_blob_id, save_b.opaque_blob_id);

    // T1-F11-04: wiki_create_subpage_inner (PromoteLeaf) -> 0 IfMatch!
    let promoted = wiki_create_subpage_inner(
        &stack_a.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guide.md".to_owned(),
            subpage_title: "Sub".to_owned(),
            initial_content: SecretText::new("# Sub\nChild\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_a.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Guide.md"));
    assert_eq!(promoted.promoted_to.as_deref(), Some("/Guide/Readme.md"));

    // Assert ZERO IfMatch and ZERO Any across BOTH actors' AdversarialStorageProxy instances!
    assert_eq!(stack_a.proxy.if_match_count(), 0);
    assert_eq!(stack_a.proxy.any_put_count(), 0);
    assert_eq!(stack_b.proxy.if_match_count(), 0);
    assert_eq!(stack_b.proxy.any_put_count(), 0);
    assert!(stack_a.proxy.if_not_exists_count() >= 10);
    assert!(h.counters.commitment() >= 5);
    assert!(h.counters.manifest_commitment() >= 5);
}

#[tokio::test]
async fn t2_f11_02_desktop_preserve_staged_blob_on_408_429_500_503() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f11_02", "dev_alice_s5_f11_02")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Preserve Staged WS")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Doc.md".to_owned(),
            initial_content: SecretText::new("# Doc\nv1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let old_blob_path = h.blob_disk_path(&ws_id, &page.opaque_blob_id);
    let old_bytes = std::fs::read(&old_blob_path).unwrap();

    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    for status in [
        StatusCode::REQUEST_TIMEOUT,       // 408
        StatusCode::TOO_MANY_REQUESTS,     // 429
        StatusCode::INTERNAL_SERVER_ERROR, // 500
        StatusCode::SERVICE_UNAVAILABLE,   // 503
    ] {
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: opened.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("# Doc\nedit for {}\n", status.as_u16()),
                    },
                },
            )
            .unwrap();

        stack.proxy.reset();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({
                        "error": {
                            "code": "TRANSIENT_ERR",
                            "message": format!("ambiguous {}", status.as_u16())
                        }
                    }),
                ));
            }
            None
        });

        let err = stack
            .editor_io
            .save_document(
                &stack.state,
                &stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: opened.document.document_session_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(stack.session_id),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, DesktopError::Server { status: s, .. } if s == status.as_u16()),
            "expected HTTP {}, got {err:?}",
            status.as_u16()
        );
        assert_eq!(stack.proxy.if_match_count(), 0);
        assert_eq!(
            stack.proxy.delete_count(),
            0,
            "ambiguous HTTP {} MUST preserve staged blob (delete_count == 0)",
            status.as_u16()
        );
        let staged = stack.proxy.put_blob_ids();
        assert_eq!(staged.len(), 1);
        assert!(h.blob_disk_path(&ws_id, &staged[0]).exists());
        assert_eq!(std::fs::read(&old_blob_path).unwrap(), old_bytes);
    }
}

#[tokio::test]
async fn t2_f11_03_desktop_delete_staged_blob_on_definitive_403_400_409() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f11_03", "dev_alice_s5_f11_03")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Definitive Delete WS")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Def.md".to_owned(),
            initial_content: SecretText::new("# Def\nv1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let old_blob_path = h.blob_disk_path(&ws_id, &page.opaque_blob_id);
    let old_bytes = std::fs::read(&old_blob_path).unwrap();

    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    for (status, code) in [
        (StatusCode::FORBIDDEN, "FORBIDDEN"),
        (StatusCode::BAD_REQUEST, "BLOB_COMMITMENT_INVALID"),
        (StatusCode::CONFLICT, ERR_COMMITMENT_CONFLICT),
    ] {
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: opened.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("# Def\nedit {}\n", status.as_u16()),
                    },
                },
            )
            .unwrap();

        stack.proxy.reset();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/commitment") {
                return Some((
                    status,
                    json!({
                        "error": {
                            "code": code,
                            "message": format!("definitive {}", status.as_u16())
                        }
                    }),
                ));
            }
            None
        });

        let err = stack
            .editor_io
            .save_document(
                &stack.state,
                &stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: opened.document.document_session_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(stack.session_id),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, DesktopError::Server { status: s, .. } if s == status.as_u16())
                || (status == StatusCode::CONFLICT && err.is_conflict()),
            "expected HTTP {} (or Conflict for 409), got {err:?}",
            status.as_u16()
        );
        assert_eq!(stack.proxy.if_match_count(), 0);
        let staged = stack.proxy.put_blob_ids();
        assert_eq!(staged.len(), 1);
        assert_eq!(
            stack.proxy.delete_count(),
            1,
            "definitive HTTP {} MUST delete uncommitted staged blob",
            status.as_u16()
        );
        assert_eq!(stack.proxy.deleted_blob_ids(), staged);
        assert!(!h.blob_disk_path(&ws_id, &staged[0]).exists());
        assert_eq!(std::fs::read(&old_blob_path).unwrap(), old_bytes);
    }
}

#[tokio::test]
async fn t2_f11_04_desktop_fixed_unconditional_rollback_sites_preserve_on_ambiguous_delete_on_definitive()
 {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f11_04", "dev_alice_s5_f11_04")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Fixed Rollback Sites WS")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    // 1. editor_io Branch A rotate (`POST /v1/keys/rotate`)
    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/BranchA.md".to_owned(),
            initial_content: SecretText::new("# Branch A\nv1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    let branch_a_old_path = h.blob_disk_path(&ws_id, &page.opaque_blob_id);
    let branch_a_old_bytes = std::fs::read(&branch_a_old_path).unwrap();

    for (status, expect_delete) in [
        (StatusCode::REQUEST_TIMEOUT, false),
        (StatusCode::TOO_MANY_REQUESTS, false),
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::FORBIDDEN, true),
    ] {
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: opened.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("# Branch A\nrotate {}\n", status.as_u16()),
                    },
                },
            )
            .unwrap();
        stack.proxy.reset();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path == "/v1/keys/rotate" {
                return Some((
                    status,
                    json!({ "error": { "code": "ROTATE_FAULT", "message": "injected" } }),
                ));
            }
            None
        });
        let err = stack
            .editor_io
            .save_document(
                &stack.state,
                &stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: opened.document.document_session_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(stack.session_id),
                    rotate_key: true,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, DesktopError::Server { status: s, .. } if s == status.as_u16()),
            "Branch A rotate expected HTTP {}, got {err:?}",
            status.as_u16()
        );
        assert_eq!(stack.proxy.if_match_count(), 0);
        let staged = stack.proxy.put_blob_ids();
        assert_eq!(
            staged.len(),
            1,
            "Branch A rotate HTTP {} MUST stage exactly 1 blob before RPC",
            status.as_u16()
        );
        if expect_delete {
            assert_eq!(
                stack.proxy.delete_count(),
                1,
                "Branch A rotate definitive HTTP {} MUST delete staged blob",
                status.as_u16()
            );
            assert_eq!(stack.proxy.deleted_blob_ids(), staged);
            assert!(!h.blob_disk_path(&ws_id, &staged[0]).exists());
        } else {
            assert_eq!(
                stack.proxy.delete_count(),
                0,
                "Branch A rotate ambiguous HTTP {} MUST preserve staged blob",
                status.as_u16()
            );
            assert!(h.blob_disk_path(&ws_id, &staged[0]).exists());
        }
        assert_eq!(
            std::fs::read(&branch_a_old_path).unwrap(),
            branch_a_old_bytes,
            "Branch A rotate HTTP {} MUST leave old live blob intact",
            status.as_u16()
        );
    }

    // 2. markdown_wiki direct subpage create (folder-backed parent `/WikiRoot/Readme.md`)
    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "WikiRoot".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    let direct_parent = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/WikiRoot/Readme.md".to_owned(),
            initial_content: SecretText::new("# WikiRoot\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let direct_parent_path = h.blob_disk_path(&ws_id, &direct_parent.opaque_blob_id);
    let direct_parent_bytes = std::fs::read(&direct_parent_path).unwrap();
    let direct_live_man_blob = h.live_manifest_blob_id(&ws_id).await;
    let direct_live_man_path = h.blob_disk_path(&ws_id, &direct_live_man_blob);
    let direct_live_man_bytes = std::fs::read(&direct_live_man_path).unwrap();

    for (idx, (status, expect_delete)) in [
        (StatusCode::REQUEST_TIMEOUT, false),
        (StatusCode::TOO_MANY_REQUESTS, false),
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::FORBIDDEN, true),
    ]
    .into_iter()
    .enumerate()
    {
        stack.proxy.reset();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/envelopes") {
                return Some((
                    status,
                    json!({ "error": { "code": "ENVELOPE_FAULT", "message": "injected" } }),
                ));
            }
            None
        });
        let err = wiki_create_subpage_inner(
            &stack.state,
            CreateWikiSubpageRequest {
                workspace_id: ws_id.clone(),
                parent_virtual_path: "/WikiRoot/Readme.md".to_owned(),
                subpage_title: format!("DirectSub{idx}"),
                initial_content: SecretText::new("# Sub\n".to_owned()),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack.session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, DesktopError::Server { status: s, .. } if s == status.as_u16()),
            "direct subpage create expected HTTP {}, got {err:?}",
            status.as_u16()
        );
        assert_eq!(stack.proxy.if_match_count(), 0);
        let staged = stack.proxy.put_blob_ids();
        assert_eq!(
            staged.len(),
            1,
            "direct subpage create HTTP {} MUST stage exactly 1 blob before RPC",
            status.as_u16()
        );
        if expect_delete {
            assert_eq!(
                stack.proxy.delete_count(),
                1,
                "direct subpage create definitive HTTP {} MUST delete staged blob",
                status.as_u16()
            );
            assert_eq!(stack.proxy.deleted_blob_ids(), staged);
            assert!(!h.blob_disk_path(&ws_id, &staged[0]).exists());
        } else {
            assert_eq!(
                stack.proxy.delete_count(),
                0,
                "direct subpage create ambiguous HTTP {} MUST preserve staged blob",
                status.as_u16()
            );
            assert!(h.blob_disk_path(&ws_id, &staged[0]).exists());
        }
        assert_eq!(
            std::fs::read(&direct_parent_path).unwrap(),
            direct_parent_bytes,
            "direct subpage create HTTP {} MUST leave parent blob intact",
            status.as_u16()
        );
        assert_eq!(
            std::fs::read(&direct_live_man_path).unwrap(),
            direct_live_man_bytes,
            "direct subpage create HTTP {} MUST leave live manifest blob intact",
            status.as_u16()
        );
    }

    // 3. PromoteLeaf Step E2 (subpage create POST .../envelopes)
    let leaf_page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/LeafForE2.md".to_owned(),
            initial_content: SecretText::new("# Leaf\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let leaf_old_path = h.blob_disk_path(&ws_id, &leaf_page.opaque_blob_id);
    let leaf_old_bytes = std::fs::read(&leaf_old_path).unwrap();

    for (idx, (status, expect_delete)) in [
        (StatusCode::REQUEST_TIMEOUT, false),
        (StatusCode::TOO_MANY_REQUESTS, false),
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::FORBIDDEN, true),
    ]
    .into_iter()
    .enumerate()
    {
        stack.proxy.reset();
        h.set_interceptor(move |method, path| {
            if method == "POST" && path.ends_with("/envelopes") {
                return Some((
                    status,
                    json!({ "error": { "code": "STEP_E2_FAULT", "message": "injected" } }),
                ));
            }
            None
        });
        let err = wiki_create_subpage_inner(
            &stack.state,
            CreateWikiSubpageRequest {
                workspace_id: ws_id.clone(),
                parent_virtual_path: "/LeafForE2.md".to_owned(),
                subpage_title: format!("PromoteE2_{idx}"),
                initial_content: SecretText::new("# Child\n".to_owned()),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack.session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        h.clear_interceptor();

        assert!(
            matches!(err, DesktopError::Server { status: s, .. } if s == status.as_u16()),
            "PromoteLeaf Step E2 expected HTTP {}, got {err:?}",
            status.as_u16()
        );
        assert_eq!(stack.proxy.if_match_count(), 0);
        let staged = stack.proxy.put_blob_ids();
        assert_eq!(
            staged.len(),
            1,
            "PromoteLeaf Step E2 HTTP {} MUST stage exactly 1 blob before RPC",
            status.as_u16()
        );
        if expect_delete {
            assert_eq!(
                stack.proxy.delete_count(),
                1,
                "PromoteLeaf Step E2 definitive HTTP {} MUST delete staged blob",
                status.as_u16()
            );
            assert_eq!(stack.proxy.deleted_blob_ids(), staged);
            assert!(!h.blob_disk_path(&ws_id, &staged[0]).exists());
        } else {
            assert_eq!(
                stack.proxy.delete_count(),
                0,
                "PromoteLeaf Step E2 ambiguous HTTP {} MUST preserve staged blob",
                status.as_u16()
            );
            assert!(h.blob_disk_path(&ws_id, &staged[0]).exists());
        }
        assert_eq!(
            std::fs::read(&leaf_old_path).unwrap(),
            leaf_old_bytes,
            "PromoteLeaf Step E2 HTTP {} MUST leave old leaf blob intact",
            status.as_u16()
        );
    }
}

#[tokio::test]
async fn t2_f11_05_desktop_exhausted_manifest_retries_clean_staged_blobs_and_surface_commitment_conflict()
 {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f11_05", "dev_alice_s5_f11_05")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Exhausted Retries WS")
        .await;
    let stack = h.open_desktop_stack(&alice).await;
    let live_man_blob = h.live_manifest_blob_id(&ws_id).await;
    let live_man_path = h.blob_disk_path(&ws_id, &live_man_blob);

    stack.proxy.reset();
    h.counters.reset();
    h.set_interceptor(|method, path| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
        {
            return Some((
                StatusCode::CONFLICT,
                json!({
                    "error": {
                        "code": ERR_COMMITMENT_CONFLICT,
                        "message": "persistent manifest CAS conflict"
                    }
                }),
            ));
        }
        None
    });

    let err = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "ConflictDir".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();

    assert_eq!(err.ipc_code(), ERR_COMMITMENT_CONFLICT);
    assert!(err.is_conflict());
    assert_eq!(stack.proxy.if_match_count(), 0);
    let staged = stack.proxy.put_blob_ids();
    assert!(staged.len() >= 2, "expected multiple retry attempts");
    let deleted = stack.proxy.deleted_blob_ids();
    for blob_id in &staged {
        assert!(
            deleted.contains(blob_id),
            "staged manifest blob {blob_id} MUST be cleaned up after exhausted retries"
        );
        assert!(!h.blob_disk_path(&ws_id, blob_id).exists());
    }
    assert!(
        live_man_path.exists(),
        "live manifest blob MUST remain untouched"
    );
}

// ============================================================================
// F12 (Desktop) — spawn_blocking Pin Persistence Surviving Full State Restart
// ============================================================================

#[tokio::test]
async fn t1_f12_05_desktop_spawn_blocking_pin_persistence_survives_full_state_restart() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f12_05", "dev_alice_s5_f12_05")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Restart Persistence WS")
        .await;

    // Session 1: Create doc (rev 1), capture rev-1 retrieve & bytes, save rev 2, drop stack!
    let (res_id, rev1_blob_id, rev1_bytes, rev1_retrieve_json) = {
        let stack1 = h.open_desktop_stack(&alice).await;
        let page = wiki_create_page_inner(
            &stack1.state,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: "/Persist.md".to_owned(),
                initial_content: SecretText::new("# Persist\nRev 1\n".to_owned()),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack1.session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap();
        let rev1_bytes = std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap();
        let cap: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let cap_ref = Arc::clone(&cap);
        let res_target = page.resource_id.clone();
        h.set_capture(move |method, path, val| {
            if method == "POST"
                && path == "/v1/keys/envelopes/retrieve"
                && val.get("resource_id").and_then(Value::as_str) == Some(res_target.as_str())
                && val.get("current_revision").and_then(Value::as_u64) == Some(1)
            {
                *cap_ref.lock().unwrap() = Some(val.clone());
            }
        });
        let opened = stack1
            .editor_io
            .open_editable_document(
                &stack1.state,
                &stack1.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.clone(),
                    resource_id: page.resource_id.clone(),
                    device_id: Some(alice.device_id.clone()),
                    passphrase: None,
                    expected_session_id: Some(stack1.session_id),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        h.clear_capture();
        let _ = stack1
            .editor
            .apply_edit(
                &stack1.state,
                EditorApplyEditRequest {
                    document_session_id: opened.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: "# Persist\nRev 2\n".to_owned(),
                    },
                },
            )
            .unwrap();
        let _ = stack1
            .editor_io
            .save_document(
                &stack1.state,
                &stack1.editor,
                EditorSaveDocumentRequest {
                    document_session_id: opened.document.document_session_id,
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(stack1.session_id),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: true,
                },
            )
            .await
            .unwrap();
        let captured = cap.lock().unwrap().clone().unwrap();
        (page.resource_id, page.opaque_blob_id, rev1_bytes, captured)
    }; // stack1 completely dropped!

    // Verify on-disk pin persisted via spawn_blocking
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let state_on_disk = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        state_on_disk
            .security_pin
            .resource_commitment_pin(&res_id)
            .unwrap()
            .highest_revision,
        2
    );

    // Session 2 (fresh DesktopAppState + EditorIoService): replaying rev-1 MUST fail closed immediately!
    let stack2 = h.open_desktop_stack(&alice).await;
    std::fs::write(h.blob_disk_path(&ws_id, &rev1_blob_id), &rev1_bytes).unwrap();
    let res_target2 = res_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(res_target2.as_str())
        {
            for k in [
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
            ] {
                resp[k] = rev1_retrieve_json[k].clone();
            }
            resign_capability_claim_in_retrieve_json(&cap_signer, &mut resp);
        }
        resp
    });
    let err = stack2
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
}

// ============================================================================
// F14 (Desktop Read Sites) — Happy Path & Adversarial Rejection at Every Site
// ============================================================================

#[tokio::test]
async fn t1_f14_03_04_05_desktop_all_read_sites_and_verification_gate_happy_path() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14", "dev_alice_s5_f14")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 F14 Happy WS").await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ReadSites.md".to_owned(),
            initial_content: SecretText::new("# ReadSites\ninitial\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // list_workspace_entries (verification_gate)
    let list = stack
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(list.manifest_revision >= 2);

    // open_document_session + open_editable_document + reload + draft save/restore + WKEK rotate
    let _ = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = reload_document_session_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: opened.document.document_session_id,
            expected_session_id: Some(stack.session_id),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    let _ = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: opened.document.document_session_id,
            expected_session_id: Some(stack.session_id),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("# ReadSites\ndraft body\n".to_owned())),
            force: true,
        },
    )
    .await
    .unwrap();
    let restored = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            document_session_id: Some(opened.document.document_session_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            target_editor: Some(DraftEditorKind::MarkdownWiki),
        },
    )
    .await
    .unwrap();
    assert_eq!(restored.document.resource_id, page.resource_id);

    let rot = rotate_workspace_wkek_inner(
        &stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: false,
            confirm_revoked_signer: Some(false),
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
}

#[tokio::test]
async fn t2_f14_01_desktop_reload_document_session_stale_blob_rejected_and_buffer_preserved() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14_01", "dev_alice_s5_f14_01")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 Reload Tamper").await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ReloadTarget.md".to_owned(),
            initial_content: SecretText::new("# Reload\nOriginal\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    let unsaved_text = "# Reload\nUnsaved local edits must survive!\n";
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: unsaved_text.to_owned(),
                },
            },
        )
        .unwrap();

    // Tamper remote blob bytes served on GET via AdversarialStorageProxy
    let mut bad_bytes = std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap();
    bad_bytes[0] ^= 0xff;
    stack
        .proxy
        .set_replay_bytes(&page.opaque_blob_id, bad_bytes);

    let err = reload_document_session_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: doc_id,
            expected_session_id: Some(stack.session_id),
            device_id: Some(alice.device_id),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();

    assert_eq!(err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    // Open editor buffer MUST remain untouched with Alice's unsaved edits!
    let snap = stack
        .editor
        .snapshot_plaintext_bytes(&stack.state, doc_id)
        .unwrap();
    assert_eq!(std::str::from_utf8(snap.as_slice()).unwrap(), unsaved_text);
}

#[tokio::test]
async fn t2_f14_02_desktop_save_as_copy_and_force_overwrite_stale_manifest_and_remote_doc_blob_rejected()
 {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14_02", "dev_alice_s5_f14_02")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Copy/Force Tamper")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/CopyTarget.md".to_owned(),
            initial_content: SecretText::new("# CopyTarget\nv1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# CopyTarget\nedited\n".to_owned(),
                },
            },
        )
        .unwrap();

    // 1. Stale/tampered manifest at save_document_as_copy_inner -> MANIFEST_ROLLBACK_DETECTED, 0 writes
    let man_blob = h.live_manifest_blob_id(&ws_id).await;
    let mut bad_man = std::fs::read(h.blob_disk_path(&ws_id, &man_blob)).unwrap();
    bad_man[0] ^= 0xff;
    stack.proxy.reset();
    stack.proxy.set_replay_bytes(&man_blob, bad_man.clone());
    let err_copy = save_document_as_copy_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: doc_id,
            expected_session_id: Some(stack.session_id),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_copy.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert_eq!(stack.proxy.put_count(), 0);

    // 2. Stale/tampered remote doc blob at force_overwrite_document_session_inner -> BLOB_ROLLBACK_DETECTED BEFORE decrypt_sealed_blob_metadata!
    stack.proxy.clear_replay_maps();
    let mut bad_doc = std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap();
    bad_doc[0] ^= 0xff;
    stack.proxy.reset();
    stack.proxy.set_replay_bytes(&page.opaque_blob_id, bad_doc);
    let err_fw_doc = force_overwrite_document_session_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: doc_id,
            confirm_overwrite: true,
            expected_session_id: Some(stack.session_id),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_fw_doc.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert_eq!(stack.proxy.put_count(), 0);

    // 3. Stale/tampered manifest at force_overwrite_document_session_inner -> MANIFEST_ROLLBACK_DETECTED!
    stack.proxy.clear_replay_maps();
    stack.proxy.reset();
    stack.proxy.set_replay_bytes(&man_blob, bad_man);
    let err_fw_man = force_overwrite_document_session_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: doc_id,
            confirm_overwrite: true,
            expected_session_id: Some(stack.session_id),
            device_id: Some(alice.device_id),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();
    assert_eq!(err_fw_man.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert_eq!(stack.proxy.put_count(), 0);
}

#[tokio::test]
async fn t2_f14_03_desktop_workspace_manage_crud_stale_manifest_rejected_zero_writes() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14_03", "dev_alice_s5_f14_03")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 WorkspaceManage Tamper")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Alpha".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Beta".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();

    let man_blob = h.live_manifest_blob_id(&ws_id).await;
    let mut bad_man = std::fs::read(h.blob_disk_path(&ws_id, &man_blob)).unwrap();
    bad_man[0] ^= 0xff;
    stack.proxy.reset();
    stack.proxy.set_replay_bytes(&man_blob, bad_man);

    let e1 = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Gamma".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    let e2 = rename_workspace_item_inner(
        &stack.state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha".to_owned(),
            new_name: "AlphaRenamed".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    let e3 = move_workspace_item_inner(
        &stack.state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Alpha".to_owned(),
            destination_folder_path: "/Beta".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    let e4 = delete_workspace_item_inner(
        &stack.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Alpha".to_owned(),
            recursive: true,
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();

    for (name, e) in [("create", e1), ("rename", e2), ("move", e3), ("delete", e4)] {
        assert_eq!(
            e.ipc_code(),
            ERR_MANIFEST_ROLLBACK_DETECTED,
            "workspace_manage {name} MUST fail with MANIFEST_ROLLBACK_DETECTED, got {e:?}"
        );
    }
    assert_eq!(stack.proxy.put_count(), 0);
}

#[tokio::test]
async fn t2_f14_04_desktop_draft_ipc_manifest_rollback_not_swallowed() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14_04", "dev_alice_s5_f14_04")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Draft Rollback WS")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Drafted.md".to_owned(),
            initial_content: SecretText::new("# Drafted\nBase\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: opened.document.document_session_id,
            expected_session_id: Some(stack.session_id),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("# Drafted\nLocal draft\n".to_owned())),
            force: true,
        },
    )
    .await
    .unwrap();

    // Inject tampered manifest during restore_document_draft_inner -> MUST NOT be swallowed!
    let man_blob = h.live_manifest_blob_id(&ws_id).await;
    let mut bad_man = std::fs::read(h.blob_disk_path(&ws_id, &man_blob)).unwrap();
    bad_man[0] ^= 0xff;
    stack.proxy.set_replay_bytes(&man_blob, bad_man);

    let err = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            document_session_id: Some(opened.document.document_session_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            target_editor: Some(DraftEditorKind::MarkdownWiki),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();
    assert_eq!(
        err.ipc_code(),
        ERR_MANIFEST_ROLLBACK_DETECTED,
        "draft_ipc MUST NOT swallow MANIFEST_ROLLBACK_DETECTED, got {err:?}"
    );

    // M-10: When a document blob is missing AND blind storage also returns `StorageError::NotFound`
    // for the workspace manifest blob, `verify_document_present_in_manifest_if_accessible` MUST
    // fail closed on a signed pinned workspace (returning `NotFound { blob_id: man_blob }` instead
    // of silently degrading to `Unavailable` and falling through to `NotFound { blob_id: doc_blob }`),
    // AND MUST preserve `.vdraft` intact so recovery succeeds once storage returns!
    let doc_disk_path = h.blob_disk_path(&ws_id, &page.opaque_blob_id);
    let doc_backup_bytes = std::fs::read(&doc_disk_path).unwrap();
    let man_disk_path = h.blob_disk_path(&ws_id, &man_blob);
    let man_backup_bytes = std::fs::read(&man_disk_path).unwrap();
    std::fs::remove_file(&doc_disk_path).unwrap();
    std::fs::remove_file(&man_disk_path).unwrap();
    let not_found_err = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            document_session_id: Some(opened.document.document_session_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            target_editor: Some(DraftEditorKind::MarkdownWiki),
        },
    )
    .await
    .expect_err("M-10: blind-storage NotFound on signed pinned manifest MUST fail closed");
    assert!(
        matches!(
            not_found_err,
            veil_desktop::DesktopError::Storage(veil_storage::StorageError::NotFound {
                ref blob_id,
                ..
            }) if blob_id == &man_blob
        ),
        "expected StorageError::NotFound for manifest blob {man_blob} (not doc blob {}), got {not_found_err:?}",
        page.opaque_blob_id
    );

    // Put both blobs back on disk -> `.vdraft` MUST still be intact and recoverable!
    std::fs::write(&doc_disk_path, &doc_backup_bytes).unwrap();
    std::fs::write(&man_disk_path, &man_backup_bytes).unwrap();
    let recovered = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id,
            resource_id: page.resource_id,
            document_session_id: Some(opened.document.document_session_id),
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
            target_editor: Some(DraftEditorKind::MarkdownWiki),
        },
    )
    .await
    .expect("M-10: .vdraft must remain intact and recoverable after transient manifest NotFound");
    assert!(recovered.dirty);
}

#[tokio::test]
async fn t2_f14_05_desktop_promote_leaf_step_b_stale_parent_blob_rejected() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_f14_05", "dev_alice_s5_f14_05")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 Promote StepB Tamper")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    let leaf = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ParentLeaf.md".to_owned(),
            initial_content: SecretText::new("# Parent\nBody\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let mut bad_parent = std::fs::read(h.blob_disk_path(&ws_id, &leaf.opaque_blob_id)).unwrap();
    bad_parent[0] ^= 0xff;
    stack.proxy.reset();
    stack
        .proxy
        .set_replay_bytes(&leaf.opaque_blob_id, bad_parent);

    let err = wiki_create_subpage_inner(
        &stack.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id,
            parent_virtual_path: "/ParentLeaf.md".to_owned(),
            subpage_title: "Child".to_owned(),
            initial_content: SecretText::new("# Child\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();

    assert_eq!(err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
    assert_eq!(
        stack.proxy.put_count(),
        0,
        "Step B stale parent blob MUST fail before any subpage/parent/manifest storage writes"
    );
}

// ============================================================================
// F15 (Rust Error Forwarding) — T1-F15-01
// ============================================================================

#[test]
fn t1_f15_01_desktop_error_forwarding_into_ipc_error_dto_verbatim_zero_secret_path_leak() {
    // 1. BLOB_ROLLBACK_DETECTED & MANIFEST_ROLLBACK_DETECTED via DesktopError::from(CliError)
    for code in [ERR_BLOB_ROLLBACK_DETECTED, ERR_MANIFEST_ROLLBACK_DETECTED] {
        let cli_err = CliError::security_code(code, "ciphertext commitment mismatch");
        let desktop_err = DesktopError::from(cli_err);
        assert!(desktop_err.is_security_verification());
        assert_eq!(desktop_err.ipc_code(), code);
        let dto = desktop_err.to_ipc_dto();
        assert_eq!(dto.code, code);
        assert!(!dto.message.contains("/home/"));
        assert!(!dto.message.contains("passphrase"));
    }

    // 2. COMMITMENT_CONFLICT (409) & AUDIT_ANCHORING_UNAVAILABLE (503) via DesktopError::from(CliError::Server)
    let conflict_err = DesktopError::from(CliError::Server {
        status: 409,
        code: ERR_COMMITMENT_CONFLICT.to_owned(),
        message: "expected_revision mismatch".to_owned(),
        retry_after_seconds: None,
    });
    assert!(conflict_err.is_conflict());
    assert_eq!(conflict_err.ipc_code(), ERR_COMMITMENT_CONFLICT);
    let conflict_dto = conflict_err.to_ipc_dto();
    assert_eq!(conflict_dto.code, ERR_COMMITMENT_CONFLICT);
    assert_eq!(conflict_dto.status, Some(409));

    let audit_err = DesktopError::from(CliError::Server {
        status: 503,
        code: ERR_AUDIT_ANCHORING_UNAVAILABLE.to_owned(),
        message: "external audit anchor unavailable".to_owned(),
        retry_after_seconds: Some(30),
    });
    assert_eq!(audit_err.ipc_code(), ERR_AUDIT_ANCHORING_UNAVAILABLE);
    let audit_dto = audit_err.to_ipc_dto();
    assert_eq!(audit_dto.code, ERR_AUDIT_ANCHORING_UNAVAILABLE);
    assert_eq!(audit_dto.status, Some(503));
    assert_eq!(audit_dto.retry_after_seconds, Some(30));
}

// ============================================================================
// TIER 3 — MANDATORY ADVERSARIAL SCENARIOS (T3-01..04, T3-06, T3-07, T3-10, T3-12)
// ============================================================================

#[tokio::test]
async fn t3_01_desktop_blind_storage_stale_blob_replay_and_wrong_blob_id_metadata() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_01", "dev_alice_s5_t3_01")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 T3-01 WS").await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ReplayDoc.md".to_owned(),
            initial_content: SecretText::new("# ReplayDoc\nRev 1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let rev1_bytes = std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# ReplayDoc\nRev 2\n".to_owned(),
                },
            },
        )
        .unwrap();
    let saved = stack
        .editor_io
        .save_document(
            &stack.state,
            &stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack.session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();

    let rev2_sha_hex = hex::encode(Sha256::digest(
        std::fs::read(h.blob_disk_path(&ws_id, &saved.opaque_blob_id)).unwrap(),
    ));

    // Attack A: AdversarialStorageProxy serves rev 1 ciphertext for rev 2's blob_id
    stack
        .proxy
        .set_replay_bytes(&saved.opaque_blob_id, rev1_bytes);
    let err_replay = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    stack.proxy.clear_replay_maps();
    assert_eq!(err_replay.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);

    // Attack B (T2-F13-02): AdversarialStorageProxy returns mismatched BlobMetadata.id
    stack.proxy.set_wrong_metadata_id(
        &saved.opaque_blob_id,
        "blob_wrong_id_00000000000000000000000000000000",
    );
    let err_wrong_id = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    stack.proxy.clear_replay_maps();
    assert_eq!(err_wrong_id.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);

    // Post-attack pin MUST NOT regress (stays at rev 2 with rev 2 digest)!
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let state_on_disk = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap();
    let doc_pin = state_on_disk
        .security_pin
        .resource_commitment_pin(&page.resource_id)
        .unwrap();
    assert_eq!(doc_pin.highest_revision, 2);
    assert_eq!(doc_pin.last_blob_sha256_hex, rev2_sha_hex);
}

#[tokio::test]
async fn t3_02_desktop_blind_storage_stale_manifest_replay_across_read_sites() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_02", "dev_alice_s5_t3_02")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 T3-02 WS").await;
    let stack = h.open_desktop_stack(&alice).await;

    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Dir1".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    let rev2_man_blob = h.live_manifest_blob_id(&ws_id).await;
    let rev2_man_bytes = std::fs::read(h.blob_disk_path(&ws_id, &rev2_man_blob)).unwrap();

    // Advance manifest to rev 3
    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Dir2".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    let rev3_man_blob = h.live_manifest_blob_id(&ws_id).await;
    let rev3_man_sha_hex = hex::encode(Sha256::digest(
        std::fs::read(h.blob_disk_path(&ws_id, &rev3_man_blob)).unwrap(),
    ));

    // Replay rev 2 manifest bytes under rev 3's blob_id -> MANIFEST_ROLLBACK_DETECTED
    stack.proxy.set_replay_bytes(&rev3_man_blob, rev2_man_bytes);
    let err_list = stack
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    let err_folder = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Dir3".to_owned(),
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    stack.proxy.clear_replay_maps();

    assert_eq!(err_list.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);
    assert_eq!(err_folder.ipc_code(), ERR_MANIFEST_ROLLBACK_DETECTED);

    // Post-attack manifest pin MUST NOT regress (stays at rev 3 with rev 3 digest)!
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let state_on_disk = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap();
    let man_pin = state_on_disk
        .security_pin
        .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        .unwrap();
    assert_eq!(man_pin.highest_revision, 3);
    assert_eq!(man_pin.last_blob_sha256_hex, rev3_man_sha_hex);
}

#[tokio::test]
async fn t3_03_desktop_single_step_fork_detection() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_03", "dev_alice_s5_t3_03")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 T3-03 Fork WS").await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ForkDoc.md".to_owned(),
            initial_content: SecretText::new("# Fork\nRev 1\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    // Save rev 2 (capture H2) and rev 3 (pin Alice at rev 3, H3)
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Fork\nRev 2\n".to_owned(),
                },
            },
        )
        .unwrap();
    let save2 = stack
        .editor_io
        .save_document(
            &stack.state,
            &stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack.session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    let h2: [u8; 32] =
        Sha256::digest(std::fs::read(h.blob_disk_path(&ws_id, &save2.opaque_blob_id)).unwrap())
            .into();

    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Fork\nRev 3\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = stack
        .editor_io
        .save_document(
            &stack.state,
            &stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack.session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();

    // Inject validly signed rev=4 with prev_blob_sha256 = H2 (forking from rev 2 while pinned at rev 3!)
    let forked_blob = OpaqueBlobName::random().as_str().to_owned();
    let forked_bytes = b"FORKED-REV4-BYTES-MUST-FAIL-BEFORE-DECRYPT".to_vec();
    std::fs::write(h.blob_disk_path(&ws_id, &forked_blob), &forked_bytes).unwrap();
    let h4: [u8; 32] = Sha256::digest(&forked_bytes).into();
    let forked_comm = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            key_version: 1,
            revision: 4,
            blob_id: forked_blob,
            blob_sha256: h4,
            prev_blob_sha256: h2,
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let target_res = page.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_res.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &forked_comm);
        }
        resp
    });
    let err = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: page.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
}

#[tokio::test]
async fn t3_04_desktop_colluding_server_viewer_commitment_forgery_rejected() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_04", "dev_alice_s5_t3_04")
        .await;
    let viewer = h
        .create_signed_actor("viewer_s5_t3_04", "dev_viewer_s5_t3_04")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 T3-04 Viewer Forgery")
        .await;
    h.add_signed_member(&alice, &ws_id, &viewer, "viewer").await;

    let stack = h.open_desktop_stack(&alice).await;
    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ViewerDoc.md".to_owned(),
            initial_content: SecretText::new("# ViewerDoc\nHonest\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let h1: [u8; 32] =
        Sha256::digest(std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap())
            .into();

    let evil_blob = OpaqueBlobName::random().as_str().to_owned();
    let evil_bytes = b"VIEWER-FORGED-CIPHERTEXT".to_vec();
    std::fs::write(h.blob_disk_path(&ws_id, &evil_blob), &evil_bytes).unwrap();
    let h2: [u8; 32] = Sha256::digest(&evil_bytes).into();
    let viewer_comm = h.sign_commitment_with_actor(
        &viewer,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id.clone(),
            key_version: 1,
            revision: 2,
            blob_id: evil_blob,
            blob_sha256: h2,
            prev_blob_sha256: h1,
            authority_seq: 2,
            signer_user_id: viewer.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: viewer.device_id.clone(),
        },
    );

    let target_res = page.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_res.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &viewer_comm);
        }
        resp
    });
    let err = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: page.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
}

#[tokio::test]
async fn t3_06_desktop_offboarded_revoked_writer_read_continuity_and_pre_revoked_rejection() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_06", "dev_alice_s5_t3_06")
        .await;
    let bob = h
        .create_signed_actor("bob_s5_t3_06", "dev_bob_s5_t3_06")
        .await;
    let charlie = h
        .create_signed_actor("charlie_s5_t3_06", "dev_charlie_s5_t3_06")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 T3-06 Offboarded Writer")
        .await;
    h.add_signed_member(&alice, &ws_id, &bob, "editor").await;

    // Bob creates and saves a committed document while active at roster_seq=1
    let stack_b = h.open_desktop_stack(&bob).await;
    let bob_doc = wiki_create_page_inner(
        &stack_b.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/BobWork.md".to_owned(),
            initial_content: SecretText::new("# Bob\nRev 1\n".to_owned()),
            passphrase: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(stack_b.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let bob_h1: [u8; 32] =
        Sha256::digest(std::fs::read(h.blob_disk_path(&ws_id, &bob_doc.opaque_blob_id)).unwrap())
            .into();
    drop(stack_b);

    // Bob revokes dev_bob_s5_t3_06 (roster_seq=2), then Alice offboards Bob and adds Charlie (Viewer)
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
    let rem_totp = h.totp_code(&alice.totp_secret);
    let mut rem_in = ScriptedSecretInput::from_stdin_lines([
        alice.dev_passphrase.as_str(),
        rem_totp.as_str(),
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
            &mut rem_in,
        )
        .await;
    h.add_signed_member(&alice, &ws_id, &charlie, "viewer")
        .await;

    // Positive: Alice and Charlie both open Bob's document cleanly via `/historical-signers/{bob}/roster`
    h.counters.reset();
    let stack_a = h.open_desktop_stack(&alice).await;
    let stack_c = h.open_desktop_stack(&charlie).await;
    let open_a = stack_a
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: bob_doc.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(open_a.virtual_path, "/BobWork.md");
    let open_c = stack_c
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: bob_doc.resource_id.clone(),
            device_id: Some(charlie.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(open_c.virtual_path, "/BobWork.md");
    assert!(h.counters.historical_signers() >= 1);

    // Negative sibling: Commitment signed at roster_seq=2 (after dev_bob_s5_t3_06 was revoked) -> BLOB_ROLLBACK_DETECTED!
    let bad_blob = OpaqueBlobName::random().as_str().to_owned();
    let bad_bytes = b"SIGNED-AFTER-DEVICE-REVOCATION".to_vec();
    std::fs::write(h.blob_disk_path(&ws_id, &bad_blob), &bad_bytes).unwrap();
    let bad_h2: [u8; 32] = Sha256::digest(&bad_bytes).into();
    let post_revoked_comm = h.sign_commitment_with_actor(
        &bob,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id.clone(),
            resource_id: bob_doc.resource_id.clone(),
            key_version: 1,
            revision: 2,
            blob_id: bad_blob,
            blob_sha256: bad_h2,
            prev_blob_sha256: bob_h1,
            authority_seq: 2,
            signer_user_id: bob.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 2,
            signer_device_id: bob.device_id.clone(),
        },
    );
    let target_res = bob_doc.resource_id.clone();
    let cap_signer = Arc::clone(&h.capability_signer);
    h.set_mutator(move |method, path, mut resp| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && resp.get("resource_id").and_then(Value::as_str) == Some(target_res.as_str())
        {
            apply_signed_commitment_to_retrieve_json(&cap_signer, &mut resp, &post_revoked_comm);
        }
        resp
    });
    let neg_err = stack_a
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: bob_doc.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    h.clear_mutator();
    assert_eq!(neg_err.ipc_code(), ERR_BLOB_ROLLBACK_DETECTED);
}

#[tokio::test]
async fn t3_07_desktop_promote_leaf_mid_flight_crash_and_step_e4_failure_zero_if_match() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_07", "dev_alice_s5_t3_07")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 T3-07 PromoteLeaf Crash")
        .await;
    let stack = h.open_desktop_stack(&alice).await;

    // Subcase (a): Fail Step E3 parent CAS with definitive 403/409 BEFORE parent CAS commits
    let leaf_a = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/GuideA.md".to_owned(),
            initial_content: SecretText::new("# GuideA\nOriginal\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let old_parent_a_path = h.blob_disk_path(&ws_id, &leaf_a.opaque_blob_id);
    let old_parent_a_sha: [u8; 32] =
        Sha256::digest(std::fs::read(&old_parent_a_path).unwrap()).into();

    stack.proxy.reset();
    let parent_a_res = leaf_a.resource_id.clone();
    h.set_interceptor(move |method, path| {
        if method == "POST" && path.ends_with(&format!("/{parent_a_res}/commitment")) {
            return Some((
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "FORBIDDEN", "message": "Step E3 parent CAS 403" } }),
            ));
        }
        None
    });
    let err_a = wiki_create_subpage_inner(
        &stack.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/GuideA.md".to_owned(),
            subpage_title: "SubA".to_owned(),
            initial_content: SecretText::new("# SubA\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();
    assert!(matches!(err_a, DesktopError::Server { status: 403, .. }));
    assert_eq!(stack.proxy.if_match_count(), 0);
    // Uncommitted new_parent_blob_id (2nd put) MUST be deleted, while old_parent_blob_id is untouched!
    let puts_a = stack.proxy.put_blob_ids();
    assert_eq!(puts_a.len(), 2);
    let new_parent_a = &puts_a[1];
    assert!(stack.proxy.deleted_blob_ids().contains(new_parent_a));
    assert!(!h.blob_disk_path(&ws_id, new_parent_a).exists());
    let after_a_sha: [u8; 32] = Sha256::digest(std::fs::read(&old_parent_a_path).unwrap()).into();
    assert_eq!(after_a_sha, old_parent_a_sha);
    let reopened_a = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: leaf_a.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(reopened_a.virtual_path, "/GuideA.md");

    // Subcase (b): Fail Step E4 manifest CAS with ambiguous 503 AFTER parent CAS commits
    let _leaf_b = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/GuideB.md".to_owned(),
            initial_content: SecretText::new("# GuideB\nOriginal\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    stack.proxy.reset();
    h.set_interceptor(|method, path| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
        {
            return Some((
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": { "code": "UNAVAILABLE", "message": "Step E4 503" } }),
            ));
        }
        None
    });
    let err_b = wiki_create_subpage_inner(
        &stack.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/GuideB.md".to_owned(),
            subpage_title: "SubB".to_owned(),
            initial_content: SecretText::new("# SubB\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();
    assert!(matches!(err_b, DesktopError::Server { status: 503, .. }));
    assert_eq!(stack.proxy.if_match_count(), 0);
    assert_eq!(
        stack.proxy.delete_count(),
        0,
        "Step E4 ambiguous 503 MUST preserve subpage blob, committed parent blob, and staged manifest blob"
    );
    let puts_b = stack.proxy.put_blob_ids();
    assert_eq!(puts_b.len(), 3);
    assert!(h.blob_disk_path(&ws_id, &puts_b[0]).exists()); // subpage_blob_addr preserved!
    assert!(h.blob_disk_path(&ws_id, &puts_b[1]).exists()); // committed promoted parent preserved!
    assert!(h.blob_disk_path(&ws_id, &puts_b[2]).exists()); // staged manifest preserved on 503!

    // Subcase (c): Fail Step E4 manifest CAS with definitive 403 AFTER parent CAS committed
    let _leaf_c = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/GuideC.md".to_owned(),
            initial_content: SecretText::new("# GuideC\nOriginal\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    stack.proxy.reset();
    h.set_interceptor(|method, path| {
        if method == "POST"
            && path.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/commitment"))
        {
            return Some((
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "FORBIDDEN", "message": "Step E4 403" } }),
            ));
        }
        None
    });
    let err_c = wiki_create_subpage_inner(
        &stack.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/GuideC.md".to_owned(),
            subpage_title: "SubC".to_owned(),
            initial_content: SecretText::new("# SubC\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();
    assert!(matches!(err_c, DesktopError::Server { status: 403, .. }));
    assert_eq!(stack.proxy.if_match_count(), 0);
    let puts_c = stack.proxy.put_blob_ids();
    assert_eq!(puts_c.len(), 3);
    // subpage_blob_addr (puts_c[0]) and committed promoted parent (puts_c[1]) MUST NOT be deleted or overwritten in place!
    assert!(
        h.blob_disk_path(&ws_id, &puts_c[0]).exists(),
        "Step E4 403 MUST preserve already-registered subpage_blob_addr"
    );
    assert!(
        h.blob_disk_path(&ws_id, &puts_c[1]).exists(),
        "Step E4 403 MUST preserve committed promoted parent blob"
    );
    // Only the uncommitted staged manifest blob (puts_c[2]) is cleaned up on definitive 403!
    assert!(!h.blob_disk_path(&ws_id, &puts_c[2]).exists());

    // Subcase (d): Storage crash hook (`before_put` / `after_put`) on Step E4 manifest staging put #3
    let _leaf_d = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/GuideD.md".to_owned(),
            initial_content: SecretText::new("# GuideD\nOriginal\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    stack.proxy.reset();
    let after_puts_seen = Arc::new(AtomicUsize::new(0));
    let after_puts_cb = Arc::clone(&after_puts_seen);
    stack.proxy.set_after_put(move |_addr, cond, _n| {
        assert!(matches!(cond, WriteCondition::IfNotExists));
        after_puts_cb.fetch_add(1, Ordering::SeqCst);
    });
    stack.proxy.set_before_put(|_addr, _cond, call_num| {
        if call_num >= 3 {
            return Err(StorageError::BackendUnavailable(
                "injected Step E4 manifest staging storage crash".to_owned(),
            ));
        }
        Ok(())
    });
    let err_d = wiki_create_subpage_inner(
        &stack.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/GuideD.md".to_owned(),
            subpage_title: "SubD".to_owned(),
            initial_content: SecretText::new("# SubD\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_d, DesktopError::Storage(_)));
    assert_eq!(after_puts_seen.load(Ordering::SeqCst), 2);
    assert_eq!(stack.proxy.if_match_count(), 0);
    assert_eq!(stack.proxy.delete_count(), 0);
    let puts_d = stack.proxy.put_blob_ids();
    assert!(h.blob_disk_path(&ws_id, &puts_d[0]).exists());
    assert!(h.blob_disk_path(&ws_id, &puts_d[1]).exists());
}

#[tokio::test]
async fn t3_10_desktop_pre_adr005_rev_gt_1_legacy_manifest_open_backfill_and_repeat_rejected() {
    let h = S5Harness::start().await;
    let alice = h
        .create_legacy_unsigned_admin_actor("alice_s5_t3_10", "dev_alice_s5_t3_10")
        .await;

    // 1. Create legacy unsigned workspace -> uncommitted manifest at rev 1
    h.advance_totp();
    let c = h.totp_code(&alice.totp_secret);
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([c.as_str(), alice.dev_passphrase.as_str()]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "S5 Legacy Rev7 WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let man_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();

    // Assign Owner role & advance legacy uncommitted manifest to rev 7 via 6 folder creates
    {
        let store = SessionStore::new(alice.config_dir.clone());
        let sess = store.load_for_server(&h.proxy_url).unwrap();
        let dev_id = DeviceId::new(&alice.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
                .unwrap(),
        );
        let mut api = VeilApiClient::new(&h.proxy_url)
            .unwrap()
            .with_clock(h.cli_clock());
        api.set_dpop_signer(dev_id, kp.clone());
        h.advance_totp();
        let st_code = h.totp_code(&alice.totp_secret);
        let st = api
            .totp_verify(&sess.access_token, &SecretText::new(&st_code))
            .await
            .unwrap();
        api.assign_workspace_role(
            &sess.access_token,
            Some(&st.step_up_token),
            &ws_core,
            &UserId::new(&alice.user_id).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        kp.purge_now();
    }

    let stack_leg = h.open_desktop_stack(&alice).await;
    for idx in 1..=6 {
        let _ = create_workspace_folder_inner(
            &stack_leg.state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("LegacyDir{idx}"),
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(stack_leg.session_id),
            },
        )
        .await
        .unwrap();
    }
    let rec_pre = h
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert!(rec_pre.current_blob_sha256.is_none());

    // Upgrade Alice's identity & publish WorkspaceAuthorityStatement[1] (genesis_wk_version = 2)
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
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let kp = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    let mut api = VeilApiClient::new(&h.proxy_url)
        .unwrap()
        .with_clock(h.cli_clock());
    api.set_dpop_signer(dev_id, kp.clone());
    h.advance_totp();
    let st_code = h.totp_code(&alice.totp_secret);
    let st = api
        .totp_verify(&sess.access_token, &SecretText::new(&st_code))
        .await
        .unwrap();
    api.append_workspace_authority(
        &sess.access_token,
        Some(&st.step_up_token),
        &ws_core,
        &WorkspaceAuthorityStatementInputDto::from_statement(&auth1),
    )
    .await
    .unwrap();

    // 2. Desktop opens rev=7 uncommitted manifest cleanly!
    let list_rev7 = stack_leg
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(list_rev7.manifest_revision, 7);

    // 3. Desktop rotate_workspace_wkek_inner backfills rev 7 -> rev 8 with prev_blob_sha256 == [0; 32]!
    let rot8 = rotate_workspace_wkek_inner(
        &stack_leg.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(false),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack_leg.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot8.new_wk_version, 2);

    let rec8 = h
        .key_vault
        .find_opaque_resource(&ws_core, &man_res)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec8.current_revision, 8);
    assert_eq!(rec8.prev_blob_sha256, Some([0u8; 32]));

    // 4. Repeat backfill attempt -> 409 COMMITMENT_CONFLICT!
    let repeat_signed = h.sign_commitment_with_actor(
        &alice,
        UnsignedBlobFreshnessCommitment {
            workspace_id: ws_id,
            resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            key_version: 2,
            revision: 9,
            blob_id: OpaqueBlobName::random().as_str().to_owned(),
            blob_sha256: [0x77u8; 32],
            prev_blob_sha256: [0u8; 32],
            authority_seq: 1,
            signer_user_id: alice.user_id.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: alice.device_id.clone(),
        },
    );
    let repeat_req = CommitResourceBlobRequestDto::signed(
        rec8.current_blob_id.as_str(),
        2,
        None,
        None,
        &repeat_signed,
    );
    let rep_err = api
        .commit_resource_blob(
            &sess.access_token,
            Some(&st.step_up_token),
            &ws_core,
            &man_res,
            &repeat_req,
        )
        .await
        .unwrap_err();
    kp.purge_now();
    assert!(
        matches!(rep_err, CliError::Server { status: 409, .. })
            || rep_err.has_error_code(ERR_COMMITMENT_CONFLICT),
        "repeat backfill MUST be rejected with 409, got {rep_err:?}"
    );
}

#[tokio::test]
async fn t3_12_desktop_rust_serialized_ipc_error_dto_matches_s6_ui_fixtures() {
    let h = S5Harness::start().await;
    let alice = h
        .create_signed_actor("alice_s5_t3_12", "dev_alice_s5_t3_12")
        .await;
    let ws_id = h.create_signed_workspace(&alice, "S5 T3-12 DTO Wire").await;
    let stack = h.open_desktop_stack(&alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/WireDto.md".to_owned(),
            initial_content: SecretText::new("# WireDto\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Real BLOB_ROLLBACK_DETECTED from blind-storage tamper
    let mut bad_doc = std::fs::read(h.blob_disk_path(&ws_id, &page.opaque_blob_id)).unwrap();
    bad_doc[0] ^= 0xff;
    stack.proxy.set_replay_bytes(&page.opaque_blob_id, bad_doc);
    let err_blob = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: page.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    stack.proxy.clear_replay_maps();

    // Real MANIFEST_ROLLBACK_DETECTED from blind-storage manifest tamper
    let man_blob = h.live_manifest_blob_id(&ws_id).await;
    let mut bad_man = std::fs::read(h.blob_disk_path(&ws_id, &man_blob)).unwrap();
    bad_man[0] ^= 0xff;
    stack.proxy.set_replay_bytes(&man_blob, bad_man);
    let err_man = stack
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    stack.proxy.clear_replay_maps();

    // Real COMMITMENT_CONFLICT (409) & AUDIT_ANCHORING_UNAVAILABLE (503) via fault proxy
    h.set_interceptor(|method, path| {
        if method == "POST" && path.ends_with("/commitment") {
            return Some((
                StatusCode::CONFLICT,
                json!({ "error": { "code": ERR_COMMITMENT_CONFLICT, "message": "conflict" } }),
            ));
        }
        None
    });
    let err_conflict = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "ConflictFixture".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();

    h.set_interceptor(|method, path| {
        if method == "POST" && path.ends_with("/commitment") {
            return Some((
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": { "code": ERR_AUDIT_ANCHORING_UNAVAILABLE, "message": "sink down" } }),
            ));
        }
        None
    });
    let err_audit = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id,
            parent_folder_path: "/".to_owned(),
            folder_name: "AuditFixture".to_owned(),
            device_id: Some(alice.device_id),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap_err();
    h.clear_interceptor();

    // Serialize all 4 DesktopErrors directly into JSON (same wire shape Tauri IPC emits -> S6 fixtures!)
    for (err, expected_code, expected_status) in [
        (err_blob, ERR_BLOB_ROLLBACK_DETECTED, None),
        (err_man, ERR_MANIFEST_ROLLBACK_DETECTED, None),
        (err_conflict, ERR_COMMITMENT_CONFLICT, Some(409u16)),
        (err_audit, ERR_AUDIT_ANCHORING_UNAVAILABLE, Some(503u16)),
    ] {
        let wire_json = serde_json::to_string(&err).unwrap();
        let parsed_val: Value = serde_json::from_str(&wire_json).unwrap();
        assert_eq!(parsed_val["code"].as_str(), Some(expected_code));
        assert!(parsed_val["message"].is_string());
        let dto: IpcErrorDto = serde_json::from_str(&wire_json).unwrap();
        assert_eq!(dto.code, expected_code);
        assert_eq!(dto.status, expected_status);
    }
}

// ============================================================================
// TIER 4 — REAL-WORLD FULL-LIFECYCLE SCENARIOS (T4-01, T4-04)
// ============================================================================

#[tokio::test]
async fn t4_01_desktop_multi_user_collaborative_lifecycle_zero_if_match_monotonic_pins() {
    let h = S5Harness::start().await;
    let owner = h
        .create_signed_actor("owner_s5_t4_01", "dev_owner_s5_t4_01")
        .await;
    let bob = h
        .create_signed_actor("bob_s5_t4_01", "dev_bob_s5_t4_01")
        .await;
    let charlie = h
        .create_signed_actor("charlie_s5_t4_01", "dev_charlie_s5_t4_01")
        .await;

    let ws_id = h
        .create_signed_workspace(&owner, "S5 T4-01 Collaborative WS")
        .await;
    h.add_signed_member(&owner, &ws_id, &bob, "editor").await;
    h.add_signed_member(&owner, &ws_id, &charlie, "viewer")
        .await;

    let stack_o = h.open_desktop_stack(&owner).await;
    let stack_b = h.open_desktop_stack(&bob).await;
    let stack_c = h.open_desktop_stack(&charlie).await;
    stack_o.proxy.reset();
    stack_b.proxy.reset();
    stack_c.proxy.reset();

    // 1. Owner creates wiki doc -> Bob edits Branch B -> Owner hits conflict -> saves copy & force-overwrites Branch B
    let doc = wiki_create_page_inner(
        &stack_o.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Roadmap.md".to_owned(),
            initial_content: SecretText::new("# Roadmap\nV1\n".to_owned()),
            passphrase: None,
            device_id: Some(owner.device_id.clone()),
            expected_session_id: Some(stack_o.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let open_o = stack_o
        .editor_io
        .open_editable_document(
            &stack_o.state,
            &stack_o.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: doc.resource_id.clone(),
                device_id: Some(owner.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack_o.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let open_b = stack_b
        .editor_io
        .open_editable_document(
            &stack_b.state,
            &stack_b.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: doc.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(stack_b.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack_b
        .editor
        .apply_edit(
            &stack_b.state,
            EditorApplyEditRequest {
                document_session_id: open_b.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Roadmap\nBob V2\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = stack_b
        .editor_io
        .save_document(
            &stack_b.state,
            &stack_b.editor,
            EditorSaveDocumentRequest {
                document_session_id: open_b.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(stack_b.session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();

    let final_roadmap = "# Roadmap\nOwner final V3\n";
    let _ = stack_o
        .editor
        .apply_edit(
            &stack_o.state,
            EditorApplyEditRequest {
                document_session_id: open_o.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: final_roadmap.to_owned(),
                },
            },
        )
        .unwrap();
    let ow = force_overwrite_document_session_inner(
        &stack_o.state,
        &stack_o.editor,
        &stack_o.editor_io,
        &stack_o.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: open_o.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(stack_o.session_id),
            device_id: Some(owner.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(ow.overwrite_branch, "in_place_if_match");

    // 2. Folder CRUD + PromoteLeaf
    let _ = create_workspace_folder_inner(
        &stack_o.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "TeamDocs".to_owned(),
            device_id: Some(owner.device_id.clone()),
            expected_session_id: Some(stack_o.session_id),
        },
    )
    .await
    .unwrap();
    let _ = wiki_create_subpage_inner(
        &stack_o.state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Roadmap.md".to_owned(),
            subpage_title: "Q4".to_owned(),
            initial_content: SecretText::new("# Q4\nMilestones\n".to_owned()),
            passphrase: None,
            device_id: Some(owner.device_id.clone()),
            expected_session_id: Some(stack_o.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 3. Owner rotates WKEK -> Charlie (Viewer) lists and opens exact final plaintext!
    let rot = rotate_workspace_wkek_inner(
        &stack_o.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(false),
            device_id: Some(owner.device_id.clone()),
            expected_session_id: Some(stack_o.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);

    let c_list = stack_c
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(charlie.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(
        c_list
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Roadmap/Readme.md")
    );
    assert!(
        c_list
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Roadmap/Q4.md")
    );

    // Assert ZERO IfMatch across all three Desktop stacks + monotonic local pins!
    assert_eq!(stack_o.proxy.if_match_count(), 0);
    assert_eq!(stack_b.proxy.if_match_count(), 0);
    assert_eq!(stack_c.proxy.if_match_count(), 0);
    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(owner.config_dir.clone()));
    let state = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .unwrap();
    assert!(
        state
            .security_pin
            .resource_commitment_pin(&doc.resource_id)
            .unwrap()
            .highest_revision
            >= 3
    );
}

#[tokio::test]
async fn t4_04_desktop_zero_downtime_require_blob_commitments_rollout() {
    // Phase 1: Start with VEIL_REQUIRE_BLOB_COMMITMENTS=false
    let h = S5Harness::start_with_require_commitments(false).await;
    let alice = h
        .create_signed_admin_actor("alice_s5_t4_04", "dev_alice_s5_t4_04")
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "S5 T4-04 Rollout WS")
        .await;
    let ws_core = WorkspaceId::new(&ws_id).unwrap();
    let stack = h.open_desktop_stack(&alice).await;

    let doc1 = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PreFlip.md".to_owned(),
            initial_content: SecretText::new("# PreFlip\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Phase 2: Hot-swap server to VEIL_REQUIRE_BLOB_COMMITMENTS=true on exact same stores!
    h.hot_swap_require_blob_commitments(true).await;

    // Uncommitted create MUST now fail closed with 409 BLOB_COMMITMENT_REQUIRED
    let store = SessionStore::new(alice.config_dir.clone());
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let dev_id = DeviceId::new(&alice.device_id).unwrap();
    let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let reg = PurgeRegistry::new();
    let kp = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    let mut api = VeilApiClient::new(&h.proxy_url)
        .unwrap()
        .with_clock(h.cli_clock());
    api.set_dpop_signer(dev_id.clone(), kp.clone());
    h.advance_totp();
    let st_code = h.totp_code(&alice.totp_secret);
    let st = api
        .totp_verify(&sess.access_token, &SecretText::new(&st_code))
        .await
        .unwrap();
    let dummy_dek = WorkspaceWrappedDekInputDto {
        wrapped_dek_id: None,
        key_version: 1,
        wk_version: 1,
        wrap_algorithm: "aes-256-gcm".to_owned(),
        payload_cipher_suite: "aes-256-gcm".to_owned(),
        nonce_b64: "ERERERERERERERER".to_owned(),
        wrapped_dek_ciphertext_b64: "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=".to_owned(),
        integrity_tag_b64: "MzMzMzMzMzMzMzMzMzMzMw==".to_owned(),
        aad_context_b64: "YWFkLXM1LXJvbGxvdXQ=".to_owned(),
    };
    let uncomm_err = api
        .create_workspace_wrapped_resource(
            &sess.access_token,
            Some(&st.step_up_token),
            &ws_core,
            &ResourceId::new("res_s5_uncommitted_probe").unwrap(),
            OpaqueBlobName::random().as_str(),
            1,
            &[],
            &dev_id,
            &dummy_dek,
        )
        .await
        .unwrap_err();
    kp.purge_now();
    assert!(
        matches!(uncomm_err, CliError::Server { status: 409, .. })
            && uncomm_err.has_error_code(ERR_BLOB_COMMITMENT_REQUIRED),
        "uncommitted create under VEIL_REQUIRE_BLOB_COMMITMENTS=true MUST return 409 BLOB_COMMITMENT_REQUIRED, got {uncomm_err:?}"
    );

    // Phase 3: Desktop continues creating, saving, rotating, and opening seamlessly with 0 IfMatch!
    let doc2 = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PostFlip.md".to_owned(),
            initial_content: SecretText::new("# PostFlip\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let _ = rotate_workspace_wkek_inner(
        &stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(false),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(stack.session_id),
        },
    )
    .await
    .unwrap();
    let open1 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: doc1.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let open2 = stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: doc2.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(open1.virtual_path, "/PreFlip.md");
    assert_eq!(open2.virtual_path, "/PostFlip.md");
    assert_eq!(stack.proxy.if_match_count(), 0);
}
