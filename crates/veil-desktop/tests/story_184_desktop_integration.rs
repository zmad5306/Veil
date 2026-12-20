//! Live End-to-End Integration & Adversarial MITM Security Test Suite for Story `#184`
//! (ADR-005 Story 3 — Desktop Rust IPC + §3.2.3 Pre-Publish Verification Gate + `#124` Pairing).
//!
//! Exercises the real in-process `veil-server` (`require_device_pop: true`), real blind storage
//! wrapped in [`SpyStorageBackend`], a programmable Axum MITM proxy with atomic mutation counters,
//! and real [`DesktopAppState`] + IPC `_inner` handlers.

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
use std::sync::atomic::{AtomicUsize, Ordering};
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
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, DeviceRosterStatementInputDto, ERR_DEVICE_PAIRING_SAS_MISMATCH,
    ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH,
    ERR_PQ_HYBRID_KEM_REQUIRED, ERR_SIGNED_AUTHORITY_REQUIRED, ERR_WKEK_COMMITMENT_INVALID,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
    EncryptedAccountRootKeystore, EncryptedDeviceKeystore, IdentityPinStore, ScriptedSecretInput,
    SecretText, SessionStore, VeilApiClient, WORKSPACE_MANIFEST_RESOURCE_ID,
    WkekEpochCommitmentDto, WkekEpochCommitmentInputDto, WorkspaceStateStore,
    run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DeviceRosterEntry, Ed25519Signature, Ed25519SigningKey,
    EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, PayloadKey, PurgeRegistry,
    RosterDeviceStatus, RosterKemAlgorithm, UnsignedDeviceRosterStatement, WkekWrapPosture,
    hash_device_roster_statement, sign_device_roster_statement,
};
use veil_desktop::{
    ApprovePairedDeviceRequest, CreateOfficeDocumentRequest, DesktopAppState, DesktopRuntimeConfig,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ListAccountDevicesRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OfficeDocumentFormat, OpenDocumentSessionRequest,
    RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest, SessionLifecycleStatus,
    ShareDocumentWithUserRequest, StorageBackendConfig, UnlockVaultRequest, VerifyTotpRequest,
    approve_paired_device_inner, create_office_document_inner, list_account_devices_inner,
    revoke_account_device_inner, rotate_workspace_wkek_inner,
};
use veil_server::{
    AppState, Argon2Config, Clock as _, InMemoryAuditStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _, SecretBytes32, ServerConfig,
    TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
    WorkspaceId as StorageWsId, WriteCondition,
};

// ---------------------------------------------------------------------------
// Programmable In-Process Axum MITM Proxy + Spy Storage Backend
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type RequestInterceptor = Arc<dyn Fn(&str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;
type BodyRequestInterceptor =
    Arc<dyn Fn(&str, &str, &str) -> Option<(StatusCode, Value)> + Send + Sync>;

#[derive(Clone, Default)]
#[allow(clippy::struct_field_names)]
struct ProxyCounters {
    post_envelopes: Arc<AtomicUsize>,
    post_rotate: Arc<AtomicUsize>,
    post_share: Arc<AtomicUsize>,
    post_manifest_share: Arc<AtomicUsize>,
    post_roster: Arc<AtomicUsize>,
}

impl ProxyCounters {
    fn reset(&self) {
        self.post_envelopes.store(0, Ordering::SeqCst);
        self.post_rotate.store(0, Ordering::SeqCst);
        self.post_share.store(0, Ordering::SeqCst);
        self.post_manifest_share.store(0, Ordering::SeqCst);
        self.post_roster.store(0, Ordering::SeqCst);
    }

    fn envelopes(&self) -> usize {
        self.post_envelopes.load(Ordering::SeqCst)
    }

    fn rotate(&self) -> usize {
        self.post_rotate.load(Ordering::SeqCst)
    }

    fn share(&self) -> usize {
        self.post_share.load(Ordering::SeqCst)
    }

    fn manifest_share(&self) -> usize {
        self.post_manifest_share.load(Ordering::SeqCst)
    }

    fn roster(&self) -> usize {
        self.post_roster.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct MitmProxyState {
    upstream_base_url: String,
    http: reqwest::Client,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    body_interceptor: Arc<Mutex<Option<BodyRequestInterceptor>>>,
    captured_rotates: Arc<Mutex<Vec<Value>>>,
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

    if method == axum::http::Method::POST {
        if path_only.ends_with("/envelopes") {
            state.counters.post_envelopes.fetch_add(1, Ordering::SeqCst);
        } else if path_only == "/v1/keys/rotate" {
            state.counters.post_rotate.fetch_add(1, Ordering::SeqCst);
        } else if path_only.ends_with("/share") {
            state.counters.post_share.fetch_add(1, Ordering::SeqCst);
            if path_only.ends_with(&format!("/{WORKSPACE_MANIFEST_RESOURCE_ID}/share")) {
                state
                    .counters
                    .post_manifest_share
                    .fetch_add(1, Ordering::SeqCst);
            }
        } else if path_only == "/v1/identity/roster" {
            state.counters.post_roster.fetch_add(1, Ordering::SeqCst);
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
    let body_interceptor_opt = state.body_interceptor.lock().unwrap().clone();
    if let Some(body_interceptor) = body_interceptor_opt {
        let req_body_str = String::from_utf8_lossy(&body_bytes);
        if let Some((override_status, override_json)) =
            body_interceptor(method.as_str(), &path_and_query, &req_body_str)
        {
            let body = serde_json::to_vec(&override_json).unwrap();
            return Response::builder()
                .status(override_status)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
        }
    }
    if method == axum::http::Method::POST
        && path_only == "/v1/keys/rotate"
        && let Ok(parsed_req) = serde_json::from_slice::<Value>(&body_bytes)
    {
        state.captured_rotates.lock().unwrap().push(parsed_req);
    }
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
    let mut final_bytes = upstream_resp.bytes().await.unwrap().to_vec();

    let mutator_opt = state.mutator.lock().unwrap().clone();
    if let Some(mutator) = mutator_opt
        && status.is_success()
        && content_type.contains("application/json")
        && let Ok(parsed) = serde_json::from_slice::<Value>(&final_bytes)
    {
        let mutated = mutator(method.as_str(), &path_only, parsed);
        final_bytes = serde_json::to_vec(&mutated).unwrap();
    }

    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(final_bytes)).unwrap()
}

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
        }
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
    }
}

impl<B: StorageBackend + Send + Sync> StorageBackend for SpyStorageBackend<B> {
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

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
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
        self.inner.delete_blob(address, expected_version)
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
    root_pk_b64: Option<String>,
}

struct TestHarness {
    server_url: String,
    proxy_url: String,
    key_vault: Arc<InMemoryKeyVaultStore>,
    counters: ProxyCounters,
    mutator: Arc<Mutex<Option<ResponseMutator>>>,
    interceptor: Arc<Mutex<Option<RequestInterceptor>>>,
    body_interceptor: Arc<Mutex<Option<BodyRequestInterceptor>>>,
    captured_rotates: Arc<Mutex<Vec<Value>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl TestHarness {
    async fn start() -> Self {
        Self::start_with_dpop(true).await
    }

    async fn start_with_dpop(require_device_pop: bool) -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "7a".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x7a; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-184-desktop-bootstrap-token-32".to_owned(),
        ));
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 600;
        cfg.capability_claim_ttl_secs = 120;
        cfg.totp_max_attempts = 20;
        cfg.totp_rate_limit_window_secs = 180;
        cfg.require_device_pop = require_device_pop;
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
        let body_interceptor: Arc<Mutex<Option<BodyRequestInterceptor>>> =
            Arc::new(Mutex::new(None));
        let captured_rotates: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
            interceptor: interceptor.clone(),
            body_interceptor: body_interceptor.clone(),
            captured_rotates: captured_rotates.clone(),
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
            counters,
            mutator,
            interceptor,
            body_interceptor,
            captured_rotates,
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

    fn set_body_interceptor<F>(&self, f: F)
    where
        F: Fn(&str, &str, &str) -> Option<(StatusCode, Value)> + Send + Sync + 'static,
    {
        *self.body_interceptor.lock().unwrap() = Some(Arc::new(f));
    }

    fn clear_body_interceptor(&self) {
        *self.body_interceptor.lock().unwrap() = None;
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
            "story184@veil.test".to_owned(),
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

    async fn create_actor(
        &self,
        username: &str,
        device_id: &str,
        init_identity: bool,
        classical_only: bool,
    ) -> Actor {
        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{username}_{device_id}"));
        let password = format!("Pw-{username}-Strong!2026");
        let dev_passphrase = format!("DevPass-{username}-{device_id}-2026");
        let root_passphrase = format!("RootPass-{username}-2026");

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
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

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
        let totp_enr = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut enr_in,
            )
            .await;
        let totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();

        self.advance_totp();
        let confirm_code = self.totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp();
        let enroll_totp = self.totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([&dev_passphrase, &enroll_totp]);
        let mut dev_args = vec![
            "--json",
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            dev_args.push("--classical-only");
        }
        let _ = self.run_cli(&config_dir, &dev_args, &mut dev_in).await;

        let root_pk_b64 = if init_identity {
            self.advance_totp();
            let id_totp = self.totp_code(&totp_secret);
            let mut id_in = ScriptedSecretInput::from_stdin_lines([
                &id_totp,
                &dev_passphrase,
                &root_passphrase,
            ]);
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
                    &mut id_in,
                )
                .await;
            Some(
                init_json["root_public_key_b64"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        } else {
            None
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

    async fn create_signed_workspace(&self, owner: &Actor, name: &str, require_pq: bool) -> String {
        self.advance_totp();
        let totp = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &totp,
            &owner.dev_passphrase,
            &owner.root_passphrase,
        ]);
        let mut args = vec![
            "--json",
            "workspace",
            "create",
            "--name",
            name,
            "--passphrase-stdin",
            "--root-passphrase-stdin",
            "--totp-stdin",
        ];
        if require_pq {
            args.push("--require-pq");
        }
        let out = self.run_cli(&owner.config_dir, &args, &mut inp).await;
        out["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn add_member(&self, owner: &Actor, ws_id: &str, member: &Actor, role: &str) {
        self.advance_totp();
        let totp = self.totp_code(&owner.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([
            &owner.dev_passphrase,
            &totp,
            &owner.root_passphrase,
        ]);
        let mut args = vec![
            "--json",
            "workspace",
            "add-member",
            "--workspace-id",
            ws_id,
            "--user-id",
            &member.user_id,
            "--role",
            role,
            "--passphrase-stdin",
            "--root-passphrase-stdin",
            "--totp-stdin",
        ];
        if let Some(ref rpk) = member.root_pk_b64 {
            args.push("--member-root-pk");
            args.push(rpk.as_str());
        }
        let _ = self.run_cli(&owner.config_dir, &args, &mut inp).await;
    }

    async fn pair_init_second_device(
        &self,
        actor: &Actor,
        new_device_id: &str,
        new_dev_pass: &str,
        classical_only: bool,
    ) -> (PathBuf, String) {
        let dev2_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{}_{new_device_id}", actor.username));
        self.advance_totp();
        let login_totp = self.totp_code(&actor.totp_secret);
        let mut login_in = ScriptedSecretInput::from_stdin_lines([&actor.password, &login_totp]);
        let _ = self
            .run_cli(
                &dev2_dir,
                &[
                    "--json",
                    "login",
                    "--username",
                    &actor.username,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut login_in,
            )
            .await;

        self.advance_totp();
        let pair_totp = self.totp_code(&actor.totp_secret);
        let mut init_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &pair_totp]);
        let mut args = vec![
            "--json",
            "device",
            "pair-init",
            "--device-id",
            new_device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            args.push("--classical-only");
        }
        let pair_json = self.run_cli(&dev2_dir, &args, &mut init_in).await;
        let sas = pair_json["pairing_sas"].as_str().unwrap().to_owned();
        (dev2_dir, sas)
    }

    async fn revoke_device_via_signed_roster(&self, actor: &Actor, revoke_dev_id: &str) {
        let store = SessionStore::new(actor.config_dir.clone());
        let sess = store.load_for_server(&self.proxy_url).unwrap();
        let mut api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());
        let ks = EncryptedDeviceKeystore::load(
            &store.device_keystore_path(&DeviceId::new(&actor.device_id).unwrap()),
        )
        .unwrap();
        let reg = PurgeRegistry::new();
        let dpop = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), dpop.clone());
        let devices = api.list_all_devices(&sess.access_token).await.unwrap();
        let prev_stmt = devices.roster_statement.unwrap().to_statement().unwrap();
        let prev_hash = hash_device_roster_statement(&prev_stmt).unwrap();
        let now_ts = self.clock.now().timestamp();
        let mut next_entries = prev_stmt.entries.clone();
        for entry in &mut next_entries {
            if entry.device_id == revoke_dev_id {
                entry.status = RosterDeviceStatus::Revoked;
                entry.revoked_at = Some(now_ts.max(entry.enrolled_at));
            }
        }
        let root_ks = EncryptedAccountRootKeystore::load(
            &store.root_keystore_path(&UserId::new(&actor.user_id).unwrap()),
        )
        .unwrap();
        let rev_stmt = root_ks
            .with_unlocked_signing_key(
                &SecretText::new(&actor.root_passphrase),
                MemoryLockPolicy::BestEffort,
                &reg,
                |rsk| {
                    Ok(sign_device_roster_statement(
                        UnsignedDeviceRosterStatement {
                            user_id: actor.user_id.clone(),
                            root_generation: 1,
                            roster_seq: prev_stmt.roster_seq + 1,
                            prev_hash,
                            issued_at: now_ts,
                            entries: next_entries,
                        },
                        rsk,
                    )?)
                },
            )
            .unwrap();
        self.advance_totp();
        let rev_step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&rev_step_code))
            .await
            .unwrap();
        let _ = api
            .append_device_roster(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &DeviceRosterStatementInputDto::from_statement(&rev_stmt),
            )
            .await
            .unwrap();
        dpop.purge_now();
    }

    async fn build_desktop_state(
        &self,
        actor: &Actor,
    ) -> (
        Arc<DesktopAppState>,
        Arc<SpyStorageBackend<NextcloudSyncBackend>>,
        uuid::Uuid,
    ) {
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        let spy = Arc::new(SpyStorageBackend::wrap(nc));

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
        (state, spy, session_id)
    }
}

// ---------------------------------------------------------------------------
// T01: Desktop Write Blocks Tampered WKEK Commitment & Authority Stripping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t01_desktop_write_blocks_tampered_wkek_commitment_and_authority_stripping() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t01", "dev_alice_t01", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Signed Alpha", false)
        .await;
    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;

    // Healthy listing pins authority_seq = 1 & v2 commitment pins.
    let listing = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(listing.authority_seq, Some(1));
    assert_eq!(listing.wk_version, 1);

    // Attack A: Tamper WkekEpochCommitment.wkek_key_commitment_hex on POST /v1/keys/envelopes/retrieve
    // and GET /wkek-commitment -> WKEK_COMMITMENT_INVALID, 0 puts, 0 envelopes.
    spy.reset();
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(comm) = body
                .get_mut("wkek_commitment")
                .and_then(Value::as_object_mut)
        {
            comm.insert(
                "wkek_key_commitment_hex".to_owned(),
                Value::String("ff".repeat(32)),
            );
        }
        if method == "GET" && path.contains("/wkek-commitment") {
            if let Some(obj) = body.as_object_mut()
                && obj.contains_key("wkek_key_commitment_hex")
            {
                obj.insert(
                    "wkek_key_commitment_hex".to_owned(),
                    Value::String("ff".repeat(32)),
                );
            }
            if let Some(arr) = body.get_mut("commitments").and_then(Value::as_array_mut) {
                for item in arr {
                    if let Some(obj) = item.as_object_mut()
                        && obj.contains_key("wkek_key_commitment_hex")
                    {
                        obj.insert(
                            "wkek_key_commitment_hex".to_owned(),
                            Value::String("ff".repeat(32)),
                        );
                    }
                }
            }
        }
        body
    });

    let err_tamper = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "blocked".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_tamper.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.envelopes(), 0);

    // Attack B: Strip WorkspaceAuthorityStatement chain for locally pinned workspace -> WORKSPACE_AUTHORITY_INVALID.
    spy.reset();
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "GET" && path.ends_with("/authority") {
            body["latest_authority_seq"] = json!(0);
            body["statements"] = json!([]);
        }
        body
    });

    let err_strip = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "stripped".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_strip.ipc_code(), ERR_WORKSPACE_AUTHORITY_INVALID);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.envelopes(), 0);
    h.clear_mutator();
}

// ---------------------------------------------------------------------------
// T02: Desktop Active Epoch Signed by Revoked Device Fails Closed (Path A)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t02_desktop_active_epoch_revoked_signer_rejected_path_a() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t02", "dev_alice_t02", true, false)
        .await;
    let bob = h.create_actor("bob_t02", "dev_bob_t02", true, false).await;
    let ws_id = h.create_signed_workspace(&alice, "PathA WS", false).await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    // Bob rotates WKEK to v2 (signed by dev_bob_t02), then revokes dev_bob_t02 via signed roster.
    h.advance_totp();
    let bob_totp1 = h.totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_totp1]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await;

    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;
    spy.reset();
    h.counters.reset();

    // MITM lies `wkek_epoch_status = "active"` despite revoked signer device!
    let mitm_hits = Arc::new(AtomicUsize::new(0));
    let mitm_hits_clone = Arc::clone(&mitm_hits);
    h.set_mutator(move |method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            mitm_hits_clone.fetch_add(1, Ordering::SeqCst);
            body["wkek_epoch_status"] = json!("active");
        }
        body
    });

    let err = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "forged_active".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(mitm_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(err.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.envelopes(), 0);
    h.clear_mutator();
}

// ---------------------------------------------------------------------------
// T03: Desktop Stale Revoked-Signer Confirmation Flow + Forged key_chain Rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t03_desktop_stale_revoked_signer_confirm_flow_and_forged_keychain_rejection() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t03", "dev_alice_t03", true, false)
        .await;
    let bob = h.create_actor("bob_t03", "dev_bob_t03", true, false).await;
    let ws_id = h.create_signed_workspace(&alice, "PathB WS", false).await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;
    // Alice pins baseline v1 before Bob rotates & revokes.
    let _ = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();

    // Bob rotates to v2 then revokes dev_bob_t03 via signed roster.
    h.advance_totp();
    let bob_totp1 = h.totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_totp1]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await;

    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    // Step A: Unconfirmed rotate_workspace_wkek returns structured StaleRevokedSignerConfirmationRequired
    // with 0 storage puts & 0 POST /v1/keys/rotate.
    spy.reset();
    h.counters.reset();
    let err = rotate_workspace_wkek_inner(
        &desktop,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.ipc_code(),
        ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
    );
    let ipc_dto = err.to_ipc_dto();
    let warning = ipc_dto
        .stale_revoked_signer_warning
        .expect("structured warning present");
    assert_eq!(warning.workspace_id, ws_id);
    assert_eq!(warning.wk_version, 2);
    assert_eq!(warning.signer_user_id, bob.user_id);
    assert_eq!(warning.signer_device_id, bob.device_id);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.rotate(), 0);

    // Step A2: Prove forged/mismatched commitment chain baseline fails closed with WKEK_COMMITMENT_INVALID
    // EVEN WHEN confirm_revoked_signer == Some(true) (never bypasses chain/key_chain proof!).
    let store = SessionStore::new(alice.config_dir.clone());
    let ws_store = WorkspaceStateStore::from_session_store(&store);
    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let saved_v1_pin = ws_store.load_optional_v2(&core_ws).unwrap().unwrap();
    let mut forged_pin = saved_v1_pin.clone();
    forged_pin.security_pin.last_wkek_commitment_hash_hex = Some("ee".repeat(32));
    // M-6 monotonic guard blocks in-place conflicting overwrites via `save_v2`, so remove the file
    // first to simulate an out-of-band tampered baseline pin on disk.
    std::fs::remove_file(ws_store.state_path(&core_ws)).unwrap();
    ws_store.save_v2(&core_ws, &forged_pin).unwrap();

    spy.reset();
    h.counters.reset();
    let err_forged = rotate_workspace_wkek_inner(
        &desktop,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(true),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_forged.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.rotate(), 0);

    // Restore genuine v1 baseline pin.
    std::fs::remove_file(ws_store.state_path(&core_ws)).unwrap();
    ws_store.save_v2(&core_ws, &saved_v1_pin).unwrap();

    // Step B: Confirmed rotate_workspace_wkek recovers cleanly to v3 & emits signed commitment.
    h.captured_rotates.lock().unwrap().clear();
    let ok = rotate_workspace_wkek_inner(
        &desktop,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(true),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(ok.previous_wk_version, 2);
    assert_eq!(ok.new_wk_version, 3);
    assert!(!ok.wkek_stale);
    let rotates = h.captured_rotates.lock().unwrap().clone();
    assert_eq!(rotates.len(), 1);
    assert_eq!(rotates[0]["wkek_commitment"]["wk_version"], json!(3));

    // Confirm local v2 pin updated to highest_wk_version == Some(3).
    let pinned = ws_store.load_optional_v2(&core_ws).unwrap().unwrap();
    assert_eq!(pinned.security_pin.highest_wk_version, Some(3));
}

// ---------------------------------------------------------------------------
// T04: Desktop Device Pairing Approval (#124 SAS Mismatch -> Clean Approval + Grant)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t04_desktop_device_pairing_approval_sas_mismatch_and_success_with_workspace_grant() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t04", "dev_alice_t04_a", true, false)
        .await;
    let ws_id = h.create_signed_workspace(&alice, "Pairing WS", false).await;

    // Enroll a second PQ device for Alice via `device pair-init` (enters pending_approval).
    let (_dev2_dir, pairing_sas) = h
        .pair_init_second_device(
            &alice,
            "dev_alice_t04_b",
            "DevPass-alice_t04-dev2-2026",
            false,
        )
        .await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;

    // Device list shows dev_a active+verified, dev_b pending_approval+unverified.
    let list_before = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let dev_a = list_before
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t04_a")
        .unwrap();
    let dev_b = list_before
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t04_b")
        .unwrap();
    assert_eq!(dev_a.status, "active");
    assert!(dev_a.roster_verified);
    assert_eq!(dev_b.status, "pending_approval");
    assert!(!dev_b.roster_verified);

    // Wrong SAS fails closed BEFORE loading RootKeystore or posting roster!
    h.counters.reset();
    let bad_sas_err = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t04_b".to_owned(),
            expected_sas_digest: "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".to_owned(),
            root_passphrase: SecretText::new("intentionally-wrong-root-pass".to_owned()),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bad_sas_err.ipc_code(), ERR_DEVICE_PAIRING_SAS_MISMATCH);
    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.manifest_share(), 0);

    // Correct SAS + root passphrase approves device and grants workspace WKEK!
    let approved = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t04_b".to_owned(),
            expected_sas_digest: pairing_sas.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(approved.device_id, "dev_alice_t04_b");
    assert_eq!(approved.status, "active");
    assert_eq!(approved.roster_seq, 2);
    assert_eq!(approved.pairing_sas, pairing_sas);
    assert_eq!(approved.granted_workspace_ids, vec![ws_id]);
    assert_eq!(h.counters.roster(), 1);
    assert_eq!(h.counters.manifest_share(), 1);

    // Device list now marks dev_b active + roster_verified == true.
    let list_after = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let dev_b_after = list_after
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t04_b")
        .unwrap();
    assert_eq!(dev_b_after.status, "active");
    assert!(dev_b_after.roster_verified);
}

// ---------------------------------------------------------------------------
// T05: list_account_devices Rejects Injected Rogue Device & Roster Rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t05_desktop_list_devices_rejects_injected_device_and_roster_rollback() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t05", "dev_alice_t05", true, false)
        .await;
    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;

    // First clean listing pins roster_seq = 1.
    let ok = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(ok.devices.len(), 1);
    assert!(ok.devices[0].roster_verified);

    // Attack A: Server injects a rogue active device absent from signed roster -> DEVICE_ROSTER_UNVERIFIED.
    let uid = alice.user_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET"
            && path == "/v1/devices"
            && let Some(arr) = body.get_mut("devices").and_then(Value::as_array_mut)
        {
            arr.push(json!({
                "device_id": "dev_rogue_injected",
                "user_id": uid,
                "label": "Rogue",
                "algorithm": "x25519",
                "public_key_b64": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=",
                "status": "active",
                "enrolled_at": "2026-04-01T00:00:00Z",
                "revoked_at": null,
                "hardware_isolation_posture": "software_only",
                "trust_posture": "software"
            }));
        }
        body
    });
    let err_inject = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_inject.ipc_code(), ERR_DEVICE_ROSTER_UNVERIFIED);
    assert!(
        !err_inject
            .to_string()
            .contains(&alice.config_dir.to_string_lossy().into_owned())
    );

    // Attack B: Server strips roster_statement for pinned account -> DEVICE_ROSTER_UNVERIFIED / ROLLBACK.
    h.set_mutator(|method, path, mut body| {
        if method == "GET" && path == "/v1/devices" {
            body["roster_statement"] = Value::Null;
            body["roster_statements"] = json!([]);
        }
        body
    });
    let err_strip = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_strip.ipc_code(),
            ERR_DEVICE_ROSTER_UNVERIFIED | ERR_DEVICE_ROSTER_ROLLBACK
        ),
        "unexpected code: {}",
        err_strip.ipc_code()
    );
    h.clear_mutator();
}

// ---------------------------------------------------------------------------
// T06: share_document_with_user Rejects Forged Recipient Key & 403 Authority Stripping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t06_desktop_share_rejects_forged_recipient_key_and_403_authority_stripping() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t06", "dev_alice_t06", true, false)
        .await;
    let bob = h.create_actor("bob_t06", "dev_bob_t06", true, false).await;
    let ws_id = h.create_signed_workspace(&alice, "Share WS", false).await;
    h.add_member(&alice, &ws_id, &bob, "viewer").await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    // Create a restricted document owned by Alice (pins workspace authority v2 locally).
    let created = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "secret_report".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();

    // Attack A: MITM substitutes Bob's X25519 public key -> DEVICE_ROSTER_UNVERIFIED, 0 POST /share.
    h.counters.reset();
    let bob_uid = bob.user_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET"
            && path.contains(&bob_uid)
            && path.ends_with("/public-keys")
            && let Some(arr) = body.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(first) = arr.first_mut().and_then(Value::as_object_mut)
        {
            first.insert(
                "public_key_b64".to_owned(),
                Value::String("mZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZk=".to_owned()),
            );
        }
        body
    });
    let err_key_sub = desktop
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_key_sub.ipc_code(), ERR_DEVICE_ROSTER_UNVERIFIED);
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();

    // Attack B: MITM returns HTTP 403 on GET /authority for locally pinned workspace -> fail closed!
    h.counters.reset();
    h.set_interceptor(|method, path| {
        if method == "GET" && path.ends_with("/authority") {
            return Some((
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "FORBIDDEN", "message": "simulated authority strip" } }),
            ));
        }
        None
    });
    let err_403 = desktop
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_403.ipc_code(), "FORBIDDEN");
    assert_eq!(h.counters.share(), 0);
    h.clear_interceptor();

    // Clean share succeeds with verified signed roster!
    let shared = desktop
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            recipient_user_id: bob.user_id,
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id),
        })
        .await
        .unwrap();
    assert_eq!(shared.shared_envelopes, 1);
    assert_eq!(shared.pq_protected_devices, 1);
    assert_eq!(h.counters.share(), 1);
}

// ---------------------------------------------------------------------------
// T07: Strict-PQ Enforcement Independent of Server Flags Rejects Classical Device
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t07_desktop_strict_pq_enforcement_server_independent_rejects_classical_device() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t07", "dev_alice_t07", true, false)
        .await;
    let carol = h
        .create_actor("carol_t07", "dev_carol_t07_legacy", false, true)
        .await;
    // Alice creates a StrictPqHybrid workspace (`--require-pq`).
    let ws_id = h.create_signed_workspace(&alice, "StrictPQ WS", true).await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    let created = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "pq_only_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();

    // Sharing with Carol's classical X25519 device MUST fail closed with PQ_HYBRID_KEM_REQUIRED
    // derived from the signed WkekEpochCommitment.wrap_posture == StrictPqHybrid!
    h.counters.reset();
    let err = desktop
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id,
            recipient_user_id: carol.user_id,
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.ipc_code(), ERR_PQ_HYBRID_KEM_REQUIRED);
    assert_eq!(h.counters.share(), 0);
}

// ---------------------------------------------------------------------------
// T08: Unpinned `share_document_with_user` Rejects Forged Commitment & 404 Stripping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t08_unpinned_share_rejects_forged_mixed_classical_commitment_and_404_stripping() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t08", "dev_alice_t08", true, false)
        .await;
    let bob = h.create_actor("bob_t08", "dev_bob_t08", true, false).await;
    let carol = h
        .create_actor("carol_t08", "dev_carol_t08_legacy", false, true)
        .await;

    // Alice creates a StrictPqHybrid workspace and adds PQ Admin Bob.
    let ws_id = h
        .create_signed_workspace(&alice, "StrictPQ T08", true)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop_alice, _spy_a, sid_alice) = h.build_desktop_state(&alice).await;
    let created = create_office_document_inner(
        &desktop_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "shared_pq_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    // Alice shares restricted doc with PQ Admin Bob (`editor`).
    desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    // Bob has a fresh unpinned local workspace state (ZERO cached `last_wkek_wrap_posture`).
    let bob_ws_state =
        WorkspaceStateStore::from_session_store(&SessionStore::new(bob.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap();
    assert!(
        bob_ws_state.is_none(),
        "Bob must start without any local workspace pin"
    );

    let (desktop_bob, _spy_b, _sid_bob) = h.build_desktop_state(&bob).await;

    // Subcase A: Compromised server returns a forged unsigned `mixed_classical` commitment
    // with recomputed `commitment_hash_hex` and invalid `[0xAA; 64]` signature.
    h.counters.reset();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET" && path.ends_with("/wkek-commitment") {
            let mut dto: WkekEpochCommitmentDto =
                serde_json::from_value(body.clone()).expect("valid dto");
            let mut comm = dto.to_commitment().expect("parse commitment");
            comm.wrap_posture = WkekWrapPosture::MixedClassical;
            comm.signature = Ed25519Signature::from_bytes([0xAA; 64]);
            let forged_hash = comm.commitment_hash().expect("hash forged");
            let forged_input = WkekEpochCommitmentInputDto::from_commitment(&comm);
            dto.wrap_posture = forged_input.wrap_posture;
            dto.signature_b64 = forged_input.signature_b64;
            dto.commitment_hash_hex = hex::encode(forged_hash);
            body = serde_json::to_value(dto).expect("serialize forged");
        }
        body
    });
    let err_forged = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();

    // Subcase B: Compromised server strips `GET /wkek-commitment` with HTTP 404.
    h.counters.reset();
    h.set_interceptor(|method, path| {
        if method == "GET" && path.ends_with("/wkek-commitment") {
            return Some((
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "NOT_FOUND", "message": "stripped" } }),
            ));
        }
        None
    });
    let err_404 = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_404.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(h.counters.share(), 0);
    h.clear_interceptor();

    // Control: Clean proxy verifies genuine signed `StrictPqHybrid` commitment and blocks
    // classical X25519 Carol with `PQ_HYBRID_KEM_REQUIRED` and 0 `/share` calls.
    h.counters.reset();
    let err_pq = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            recipient_user_id: carol.user_id,
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id),
        })
        .await
        .unwrap_err();
    assert_eq!(err_pq.ipc_code(), ERR_PQ_HYBRID_KEM_REQUIRED);
    assert_eq!(h.counters.share(), 0);
}

// ---------------------------------------------------------------------------
// T09: `list_account_devices_inner` Anchors to Local RootKeystore & Revoked Not Verified
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t09_list_account_devices_anchors_local_root_keystore_and_marks_revoked_unverified() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t09", "dev_alice_t09", true, false)
        .await;

    // Remove `identity_pins.json` so `IdentityPinStore` is completely empty while
    // `identities/<uid>.root.keystore.json` remains on disk.
    let pins_path = alice.config_dir.join("identity_pins.json");
    if pins_path.exists() {
        std::fs::remove_file(&pins_path).unwrap();
    }

    let (desktop, _spy, sid) = h.build_desktop_state(&alice).await;

    // Build a forged self-consistent `RPK_evil` + `DeviceRosterStatement[1, 1]` containing
    // an attacker device `dev_evil_takeover`.
    let evil_rsk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dev_sig = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
    let evil_dev_vk = evil_dev_sig.verifying_key().unwrap();
    let evil_dev_x25519 = veil_crypto::ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    let now_ts = h.clock.now().timestamp();
    let evil_stmt = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: alice.user_id.clone(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: now_ts,
            entries: vec![DeviceRosterEntry {
                device_id: "dev_evil_takeover".to_owned(),
                status: RosterDeviceStatus::Active,
                kem_algorithm: RosterKemAlgorithm::X25519,
                public_key_x25519: *evil_dev_x25519.public_key().as_bytes(),
                public_key_mlkem: Vec::new(),
                device_signing_pk: *evil_dev_vk.as_bytes(),
                enrolled_at: now_ts,
                revoked_at: None,
            }],
        },
        &evil_rsk,
    )
    .unwrap();
    let evil_hash = hash_device_roster_statement(&evil_stmt).unwrap();
    let evil_stmt_input = DeviceRosterStatementInputDto::from_statement(&evil_stmt);
    let evil_rpk_b64 = evil_stmt_input.root_pk_b64.clone();
    let evil_x25519_b64 = evil_stmt_input.entries[0].public_key_x25519_b64.clone();
    let evil_ed25519_b64 = evil_stmt_input.entries[0].device_signing_pk_b64.clone();
    let now_rfc3339 = h.clock.now().to_rfc3339();
    let evil_stmt_json = json!({
        "format_version": evil_stmt_input.format_version,
        "signature_algorithm": evil_stmt_input.signature_algorithm,
        "user_id": evil_stmt_input.user_id,
        "root_generation": evil_stmt_input.root_generation,
        "roster_seq": evil_stmt_input.roster_seq,
        "prev_hash_hex": evil_stmt_input.prev_hash_hex,
        "statement_hash_hex": hex::encode(evil_hash),
        "root_pk_b64": evil_rpk_b64,
        "issued_at": evil_stmt_input.issued_at,
        "recorded_at": now_rfc3339,
        "entries": evil_stmt_input.entries,
        "signature_b64": evil_stmt_input.signature_b64,
    });
    let uid_clone = alice.user_id.clone();
    h.set_interceptor(move |method, path| {
        if method == "GET" && path == "/v1/devices" {
            return Some((
                StatusCode::OK,
                json!({
                    "devices": [{
                        "device_id": "dev_evil_takeover",
                        "user_id": uid_clone,
                        "label": "Evil Attacker Device",
                        "algorithm": "x25519",
                        "public_key_b64": evil_x25519_b64,
                        "public_key_mlkem768_b64": null,
                        "public_key_ed25519_b64": evil_ed25519_b64,
                        "trust_posture": "trusted",
                        "status": "active",
                        "enrolled_at": now_rfc3339,
                        "revoked_at": null
                    }],
                    "root_identity": {
                        "user_id": uid_clone,
                        "root_generation": 1,
                        "signature_algorithm": "ed25519",
                        "root_public_key_b64": evil_rpk_b64,
                        "current_roster_seq": 1,
                        "current_roster_hash_hex": hex::encode(evil_hash),
                        "created_at": now_rfc3339,
                        "updated_at": now_rfc3339
                    },
                    "roster_statement": evil_stmt_json,
                    "roster_statements": [evil_stmt_json]
                }),
            ));
        }
        None
    });

    // Must fail closed with IDENTITY_KEY_MISMATCH against local RootKeystore without poisoning pins!
    let err = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.ipc_code(), ERR_IDENTITY_KEY_MISMATCH);
    let pin_after_attack =
        IdentityPinStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .load_snapshot()
            .unwrap()
            .get_pin(&h.proxy_url, &UserId::new(&alice.user_id).unwrap())
            .unwrap()
            .cloned();
    assert!(
        pin_after_attack.is_none(),
        "IdentityPinStore must NOT be poisoned by rejected RPK_evil"
    );
    h.clear_interceptor();

    // Pair & approve a second device, then revoke it via signed roster, and verify
    // `roster_verified` is `true` strictly for `"active"` and `false` for `"revoked"`.
    let (_dev2_dir, sas2) = h
        .pair_init_second_device(&alice, "dev_alice_t09_b", "DevPass2-t09", false)
        .await;
    h.advance_totp();
    desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&alice.totp_secret)),
        })
        .await
        .unwrap();
    approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t09_b".to_owned(),
            expected_sas_digest: sas2,
            root_passphrase: SecretText::new(&alice.root_passphrase),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    h.revoke_device_via_signed_roster(&alice, "dev_alice_t09_b")
        .await;

    let listed = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    let active_dev = listed
        .devices
        .iter()
        .find(|d| d.device_id == alice.device_id)
        .unwrap();
    let revoked_dev = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t09_b")
        .unwrap();
    assert_eq!(active_dev.status, "active");
    assert!(active_dev.roster_verified);
    assert_eq!(revoked_dev.status, "revoked");
    assert!(
        !revoked_dev.roster_verified,
        "revoked devices must always report roster_verified = false"
    );
}

// ---------------------------------------------------------------------------
// T10: Path B `open_document_session` Succeeds on Valid Stale Revoked-Signer `key_chain`
//      and Fails Closed on Forged `key_chain`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t10_path_b_open_document_session_stale_revoked_signer_valid_and_forged_key_chain() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t10", "dev_alice_t10", true, false)
        .await;
    let bob = h
        .create_actor("bob_t10", "dev_bob_t10_1", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "PathB Open WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    // Alice lists workspace entries to locally pin `local_highest_wk_version = 1`.
    let (desktop_alice, _spy_a, _sid_a) = h.build_desktop_state(&alice).await;
    let _ = desktop_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();

    let ws_pin_v1 =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap()
            .unwrap();
    assert_eq!(ws_pin_v1.security_pin.highest_wk_version, Some(1));

    // Bob pairs & approves a second device `dev_bob_t10_2` (granting workspace access),
    // rotates WKEK to v2 using `dev_bob_t10_2`, and creates a team-pool doc at `wwd.wk_version == 2`.
    let (bob_dev2_dir, bob_sas2) = h
        .pair_init_second_device(&bob, "dev_bob_t10_2", "DevPass2-bob-t10", false)
        .await;
    let (desktop_bob_1, _spy_b1, sid_b1) = h.build_desktop_state(&bob).await;
    h.advance_totp();
    desktop_bob_1
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&bob.totp_secret)),
        })
        .await
        .unwrap();
    approve_paired_device_inner(
        &desktop_bob_1,
        ApprovePairedDeviceRequest {
            device_id: "dev_bob_t10_2".to_owned(),
            expected_sas_digest: bob_sas2,
            root_passphrase: SecretText::new(&bob.root_passphrase),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(sid_b1),
        },
    )
    .await
    .unwrap();

    let bob_dev2 = Actor {
        username: bob.username.clone(),
        user_id: bob.user_id.clone(),
        device_id: "dev_bob_t10_2".to_owned(),
        config_dir: bob_dev2_dir,
        password: bob.password.clone(),
        dev_passphrase: "DevPass2-bob-t10".to_owned(),
        root_passphrase: bob.root_passphrase.clone(),
        totp_secret: bob.totp_secret.clone(),
        root_pk_b64: bob.root_pk_b64.clone(),
    };
    let (desktop_bob_2, _spy_b2, sid_b2) = h.build_desktop_state(&bob_dev2).await;
    h.advance_totp();
    desktop_bob_2
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&bob.totp_secret)),
        })
        .await
        .unwrap();
    let rot = rotate_workspace_wkek_inner(
        &desktop_bob_2,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: Some("dev_bob_t10_2".to_owned()),
            expected_session_id: Some(sid_b2),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);

    let created = create_office_document_inner(
        &desktop_bob_2,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "stale_epoch_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some("dev_bob_t10_2".to_owned()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(sid_b2),
        },
    )
    .await
    .unwrap();
    assert_eq!(created.wk_version, Some(2));

    // Bob revokes `dev_bob_t10_2` via signed roster -> v2 is now `"stale"` with a revoked signer!
    h.revoke_device_via_signed_roster(&bob, "dev_bob_t10_2")
        .await;

    // Subcase A: Alice (locally pinned at v1) opens the team-pool document at `wwd.wk_version == 2`.
    // Path B downloads manifest, verifies `key_chain` back to Alice's pinned v1, and SUCCEEDS!
    let opened = desktop_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened.wk_version, Some(2));
    desktop_alice
        .close_document_session(opened.document_session_id)
        .unwrap();

    // Subcase B: Rewind Alice's local pin back to v1 and tamper the manifest's `key_chain`
    // (re-sealing the manifest with valid WKEK v2 but an empty `key_chain`).
    let alice_ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let alice_core_ws = WorkspaceId::new(&ws_id).unwrap();
    std::fs::remove_file(alice_ws_store.state_path(&alice_core_ws)).unwrap();
    alice_ws_store.save_v2(&alice_core_ws, &ws_pin_v1).unwrap();

    // Decrypt the live v2 manifest using Alice's keystore, strip `key_chain`, and overwrite on storage.
    let store_a = SessionStore::new(alice.config_dir.clone());
    let sess_a = store_a.load_for_server(&h.proxy_url).unwrap();
    let mut api_a = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks_a = EncryptedDeviceKeystore::load(
        &store_a.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let kp_a = reg.register_secret(
        ks_a.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api_a.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), kp_a.clone());
    let manifest_resp = veil_cli::ephemeral_retrieve_verified(
        &api_a,
        &store_a,
        &sess_a,
        None,
        &WorkspaceId::new(&ws_id).unwrap(),
        &veil_core::ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &DeviceId::new(&alice.device_id).unwrap(),
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    let manifest_env = veil_cli::envelope_codec::find_active_device_envelope(
        &manifest_resp.envelopes,
        &alice.device_id,
        manifest_resp.current_key_version,
    )
    .unwrap();
    let (wkek_v2, _) = kp_a
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                manifest_env,
                kp,
                &ws_id,
                &alice.device_id,
                manifest_resp.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })
        .unwrap();
    let wkek_key = PayloadKey::from_secret_buffer(wkek_v2).unwrap();
    let nc =
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(h.sync_root.path()))
            .unwrap();
    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let storage_ws = core_ws.to_storage_id().unwrap();
    let crypto_ws = core_ws.to_crypto_id().unwrap();
    nc.mount_workspace(&storage_ws).await.unwrap();
    let manifest_addr = BlobAddress::new(
        storage_ws.clone(),
        veil_storage::BlobId::new(&manifest_resp.current_blob_id).unwrap(),
    );
    let (raw_manifest, _manifest_meta) = nc
        .get_blob(&manifest_addr)
        .await
        .unwrap()
        .into_bytes_bounded(8 * 1024 * 1024)
        .await
        .unwrap();
    let mut manifest = EncryptedWorkspaceManifest::from_bytes(&raw_manifest)
        .unwrap()
        .open(
            &crypto_ws,
            &wkek_key,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap();
    // Forge/strip `key_chain` so continuity back to pinned v1 is broken, and commit it with a
    // valid Story 4 `BlobFreshnessCommitment` so blob freshness passes and Story 3 Path B's
    // `key_chain` continuity check catches the forgery with `WKEK_COMMITMENT_INVALID`!
    manifest.key_chain.clear();
    let effective_ts = h.clock.now().max(manifest.created_at);
    manifest.bump_revision(effective_ts).unwrap();
    let forged_rev = manifest.revision;
    let forged_manifest_bytes = EncryptedWorkspaceManifest::seal(
        &crypto_ws,
        &manifest,
        CipherSuite::Aes256Gcm,
        &wkek_key,
        veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let forged_blob_name = veil_crypto::OpaqueBlobName::random();
    let forged_manifest_addr = BlobAddress::new(
        storage_ws,
        veil_storage::BlobId::new(forged_blob_name.as_str()).unwrap(),
    );
    nc.put_blob_atomic(
        &forged_manifest_addr,
        BlobStream::from_bytes(forged_manifest_bytes.clone()),
        WriteCondition::IfNotExists,
    )
    .await
    .unwrap();
    h.advance_totp();
    let step_a = api_a
        .totp_verify(
            &sess_a.access_token,
            &SecretText::new(h.totp_code(&alice.totp_secret)),
        )
        .await
        .unwrap();
    let auth_chain = api_a
        .get_workspace_authority(&sess_a.access_token, &core_ws, None)
        .await
        .unwrap();
    let latest_auth_seq = auth_chain.statements.last().unwrap().authority_seq;
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let roster_resp = api_a
        .get_all_user_device_public_keys_with_roster(
            &sess_a.access_token,
            Some(&step_a.step_up_token),
            &UserId::new(&alice.user_id).unwrap(),
            Some(&core_ws),
            None,
            Some(&alice_dev_id),
            None,
        )
        .await
        .unwrap();
    let latest_roster = roster_resp.roster_statements.last().unwrap();
    let prev_sha = if manifest_resp.current_revision.is_some() {
        veil_cli::sha256_bytes(&raw_manifest)
    } else {
        [0u8; 32]
    };
    let forged_sha = veil_cli::sha256_bytes(&forged_manifest_bytes);
    let signed_comm = veil_cli::build_signed_blob_commitment(
        &kp_a,
        &core_ws,
        &veil_core::ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        manifest_resp.current_key_version,
        forged_rev,
        forged_blob_name.as_str(),
        forged_sha,
        prev_sha,
        &alice.user_id,
        &DeviceId::new(&alice.device_id).unwrap(),
        veil_cli::CallerCommitmentSignerCoords {
            authority_seq: latest_auth_seq,
            signer_root_generation: latest_roster.root_generation,
            signer_roster_seq: latest_roster.roster_seq,
        },
    )
    .unwrap();
    // Simulate a compromised server advancing the manifest pointer to the forged stale-epoch blob
    // (HTTP POST .../commitment is now rightly blocked by M-3 `409 WKEK_EPOCH_STALE`).
    let expected_sha = manifest_resp.current_revision.map(|_| prev_sha);
    h.key_vault
        .commit_resource_blob(veil_server::keys::CommitResourceBlobInput {
            workspace_id: core_ws.clone(),
            resource_id: veil_core::ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            expected_blob_id: veil_storage::BlobId::new(&manifest_resp.current_blob_id).unwrap(),
            expected_key_version: manifest_resp.current_key_version,
            expected_blob_sha256: expected_sha,
            expected_revision: manifest_resp.current_revision,
            new_blob_id: veil_storage::BlobId::new(forged_blob_name.as_str()).unwrap(),
            new_blob_sha256: forged_sha,
            new_revision: signed_comm.revision,
            authority_seq: signed_comm.authority_seq,
            signer_user_id: UserId::new(&signed_comm.signer_user_id).unwrap(),
            signer_root_generation: signed_comm.signer_root_generation,
            signer_roster_seq: signed_comm.signer_roster_seq,
            signer_device_id: DeviceId::new(&signed_comm.signer_device_id).unwrap(),
            signature_algorithm: signed_comm.signature_algorithm,
            signature: *signed_comm.signature.as_bytes(),
            pq_signature: signed_comm.pq_signature.clone(),
            enforce_stale_wkek: false,
            now: h.clock.now(),
        })
        .await
        .unwrap();

    // Opening the document MUST now fail closed with `WKEK_COMMITMENT_INVALID`!
    let err_forged = desktop_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            device_id: Some(alice.device_id),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_forged.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
}

// ---------------------------------------------------------------------------
// T11: Signed-Roster `revoke_account_device_inner` Fail-Closed & Signed Tombstone
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t11_signed_roster_revoke_account_device_requires_root_passphrase_and_preserves_roster_sync()
 {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t11", "dev_alice_t11_1", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Signed Revoke WS", false)
        .await;

    let (_dev2_dir, sas2) = h
        .pair_init_second_device(&alice, "dev_alice_t11_2", "DevPass2-t11", false)
        .await;
    let (desktop, _spy, sid) = h.build_desktop_state(&alice).await;
    h.advance_totp();
    desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&alice.totp_secret)),
        })
        .await
        .unwrap();
    approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t11_2".to_owned(),
            expected_sas_digest: sas2,
            root_passphrase: SecretText::new(&alice.root_passphrase),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    // Subcase A: Revoking without `root_passphrase` on a signed-roster account MUST fail closed
    // with `SIGNED_AUTHORITY_REQUIRED` without calling unsigned `/revoke` (zero directory desync!).
    h.advance_totp();
    desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&alice.totp_secret)),
        })
        .await
        .unwrap();
    let err_missing_pw = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_t11_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_missing_pw.ipc_code(), ERR_SIGNED_AUTHORITY_REQUIRED);

    // Subsequent `list_account_devices_inner` remains 100% healthy (zero self-DoS).
    let before = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    let peer_before = before
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t11_2")
        .unwrap();
    assert_eq!(peer_before.status, "active");
    assert!(peer_before.roster_verified);

    // Subcase B: Revoking WITH `root_passphrase` appends a signed `DeviceRosterStatement`
    // tombstone, marks affected workspaces stale, updates `IdentityPinStore`, and keeps
    // `list_account_devices_inner` green!
    h.counters.reset();
    let revoked = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_t11_2".to_owned(),
            root_passphrase: Some(SecretText::new(&alice.root_passphrase)),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(revoked.device_id, "dev_alice_t11_2");
    assert_eq!(revoked.status, "revoked");
    assert!(!revoked.revoked_current_device);
    assert!(revoked.affected_stale_workspace_ids.contains(&ws_id));
    assert_eq!(h.counters.roster(), 1);

    // Immediately refreshing devices settings succeeds cleanly with zero roster desync!
    let after = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    let primary_after = after
        .devices
        .iter()
        .find(|d| d.device_id == alice.device_id)
        .unwrap();
    let peer_after = after
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t11_2")
        .unwrap();
    assert_eq!(primary_after.status, "active");
    assert!(primary_after.roster_verified);
    assert_eq!(peer_after.status, "revoked");
    assert!(!peer_after.roster_verified);
}

// ---------------------------------------------------------------------------
// T12 (Tier 5 — C-2): Unpinned `share_document_with_user` 403 Authority Stripping
//   Blocks Workspace Member (`WORKSPACE_AUTHORITY_INVALID`, 0 `/share`) While
//   Preserving Legitimate External Share-Only Collaborator (`caller_workspace_role == None`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t12_tier5_unpinned_share_403_authority_stripping_blocks_member_allows_external_collaborator()
 {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t12", "dev_alice_t12", true, false)
        .await;
    let bob = h.create_actor("bob_t12", "dev_bob_t12", true, false).await;
    let carol = h
        .create_actor("carol_t12", "dev_carol_t12", true, false)
        .await;

    // Bootstrap an external global-admin user `ext_t12` who is NOT a workspace member of `ws_id`
    // (`caller_workspace_role == None`), then enroll their PQ device and root identity via CLI.
    let ext_config_dir = h.work_dir.path().join("cfg_ext_t12_dev_ext_t12");
    let ext_password = "Pw-ext_t12-Strong!2026".to_owned();
    let ext_dev_passphrase = "DevPass-ext_t12-dev_ext_t12-2026".to_owned();
    let ext_root_passphrase = "RootPass-ext_t12-2026".to_owned();
    let http_client = reqwest::Client::new();
    let bootstrap_resp: Value = http_client
        .post(format!("{}/v1/admin/bootstrap", h.proxy_url))
        .header(
            "x-veil-bootstrap-token",
            "story-184-desktop-bootstrap-token-32",
        )
        .json(&json!({
            "username": "ext_t12",
            "password": ext_password,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ext_user_id = bootstrap_resp["user_id"].as_str().unwrap().to_owned();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([&ext_password]);
    let _ = h
        .run_cli(
            &ext_config_dir,
            &[
                "--json",
                "login",
                "--username",
                "ext_t12",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await;
    let mut totp_enr_in = ScriptedSecretInput::from_stdin_lines([&ext_password]);
    let totp_enr = h
        .run_cli(
            &ext_config_dir,
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut totp_enr_in,
        )
        .await;
    let ext_totp_secret = totp_enr["secret_base32"].as_str().unwrap().to_owned();
    h.advance_totp();
    let ext_confirm = h.totp_code(&ext_totp_secret);
    let mut confirm_in = ScriptedSecretInput::from_stdin_lines([&ext_confirm]);
    let _ = h
        .run_cli(
            &ext_config_dir,
            &["--json", "totp", "confirm", "--code-stdin"],
            &mut confirm_in,
        )
        .await;
    h.advance_totp();
    let ext_step1 = h.totp_code(&ext_totp_secret);
    let mut dev_in = ScriptedSecretInput::from_stdin_lines([&ext_dev_passphrase, &ext_step1]);
    let _ = h
        .run_cli(
            &ext_config_dir,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_ext_t12",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut dev_in,
        )
        .await;
    h.advance_totp();
    let ext_step2 = h.totp_code(&ext_totp_secret);
    let mut root_in = ScriptedSecretInput::from_stdin_lines([
        &ext_step2,
        &ext_dev_passphrase,
        &ext_root_passphrase,
    ]);
    let init_json = h
        .run_cli(
            &ext_config_dir,
            &[
                "--json",
                "identity",
                "init",
                "--passphrase-stdin",
                "--root-passphrase-stdin",
                "--totp-stdin",
            ],
            &mut root_in,
        )
        .await;
    let ext_actor = Actor {
        username: "ext_t12".to_owned(),
        user_id: ext_user_id,
        device_id: "dev_ext_t12".to_owned(),
        config_dir: ext_config_dir,
        password: ext_password,
        dev_passphrase: ext_dev_passphrase,
        root_passphrase: ext_root_passphrase,
        totp_secret: ext_totp_secret,
        root_pk_b64: Some(
            init_json["root_public_key_b64"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
    };

    // Alice creates a signed workspace, adds Bob as workspace `admin` (ext_actor is NOT added!).
    let ws_id = h
        .create_signed_workspace(&alice, "T12 Authority Strip WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop_alice, _spy_a, sid_alice) = h.build_desktop_state(&alice).await;
    let created = create_office_document_inner(
        &desktop_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "t12_restricted_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    // Alice shares the restricted doc with workspace Admin Bob (`editor`) AND with external
    // non-member collaborator `ext_actor` (`admin` on this document ONLY).
    desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: ext_actor.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    // Elevate ext_actor's resource-scoped role on `created.resource_id` ONLY to `admin`
    // (still ZERO workspace-wide role, so `caller_workspace_role == None`).
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let alice_reg = PurgeRegistry::new();
    let alice_kp = alice_reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.dev_passphrase), &alice_reg)
            .unwrap(),
    );
    let mut alice_api = VeilApiClient::new(&h.proxy_url)
        .unwrap()
        .with_clock(h.cli_clock());
    alice_api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), alice_kp);
    let alice_login = alice_api
        .login(&alice.username, &SecretText::new(&alice.password))
        .await
        .unwrap();
    h.advance_totp();
    let alice_step_up = alice_api
        .totp_verify(
            &alice_login.access_token,
            &SecretText::new(h.totp_code(&alice.totp_secret)),
        )
        .await
        .unwrap();
    alice_api
        .assign_resource_role(
            &alice_login.access_token,
            Some(&alice_step_up.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &veil_core::ResourceId::new(&created.resource_id).unwrap(),
            &UserId::new(&ext_actor.user_id).unwrap(),
            "admin",
        )
        .await
        .unwrap();

    // Verify neither Bob nor ext_actor has any local signed workspace pin yet.
    assert!(
        WorkspaceStateStore::from_session_store(&SessionStore::new(bob.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        WorkspaceStateStore::from_session_store(&SessionStore::new(ext_actor.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap()
            .is_none()
    );

    let (desktop_bob, _spy_b, _sid_bob) = h.build_desktop_state(&bob).await;
    let (desktop_ext, _spy_e, _sid_ext) = h.build_desktop_state(&ext_actor).await;

    // MITM / server returns HTTP 403 on `GET /v1/workspaces/{ws_id}/authority`.
    h.set_interceptor(|method, path| {
        if method == "GET" && path.ends_with("/authority") {
            return Some((
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "FORBIDDEN", "message": "authority denied" } }),
            ));
        }
        None
    });

    // (a) Unpinned workspace member Bob (`caller_workspace_role == Some("admin")`) MUST fail closed
    //     with `WORKSPACE_AUTHORITY_INVALID` and 0 envelopes posted to `/share`!
    h.counters.reset();
    let err_member = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_member.ipc_code(), ERR_WORKSPACE_AUTHORITY_INVALID);
    assert_eq!(
        h.counters.share(),
        0,
        "unpinned workspace member must post ZERO envelopes when GET /authority returns 403"
    );

    // (b) Legitimate external share-only collaborator (`caller_workspace_role == None`) STILL
    //     succeeds cleanly when `GET /authority` returns 403!
    h.counters.reset();
    let shared_ext = desktop_ext
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            recipient_user_id: carol.user_id,
            role: "viewer".to_owned(),
            device_id: Some(ext_actor.device_id),
        })
        .await
        .unwrap();
    assert_eq!(shared_ext.shared_envelopes, 1);
    assert_eq!(shared_ext.pq_protected_devices, 1);
    assert_eq!(h.counters.share(), 1);
    h.clear_interceptor();
}

// ---------------------------------------------------------------------------
// T13 (Round-1 H-7): Manifest-404 Stripping & Branch A StrictPqHybrid Enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t13_r1_h7_manifest_404_stripping_and_branch_a_strict_pq_enforcement() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t13_r1", "dev_alice_t13", true, false)
        .await;
    let bob = h
        .create_actor("bob_t13_r1", "dev_bob_t13", true, false)
        .await;
    let carol_classical = h
        .create_actor("carol_t13_r1", "dev_carol_t13_legacy", false, true)
        .await;

    // Alice creates a signed `StrictPqHybrid` workspace and adds PQ Admin Bob.
    let ws_id = h
        .create_signed_workspace(&alice, "R1 H7 StrictPQ WS", true)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop_alice, _spy_a, sid_alice) = h.build_desktop_state(&alice).await;
    // Creating a restricted `.docx` pins the signed workspace locally on Alice's device.
    let created = create_office_document_inner(
        &desktop_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "h7_restricted_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    // Grant classical Carol a resource-scoped viewer role on `created.resource_id` so
    // `GET /users/{carol}/devices/public-keys?workspace_id=...&resource_id=...` returns her
    // classical X25519 device key during Bob's Branch A key rotation in Subcase B.
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let alice_reg = PurgeRegistry::new();
    let alice_kp = alice_reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.dev_passphrase), &alice_reg)
            .unwrap(),
    );
    let mut alice_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    alice_api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), alice_kp.clone());
    h.advance_totp();
    let alice_step = alice_api
        .totp_verify(
            &alice_sess.access_token,
            &SecretText::new(h.totp_code(&alice.totp_secret)),
        )
        .await
        .unwrap();
    alice_api
        .assign_resource_role(
            &alice_sess.access_token,
            Some(&alice_step.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &veil_core::ResourceId::new(&created.resource_id).unwrap(),
            &UserId::new(&carol_classical.user_id).unwrap(),
            "viewer",
        )
        .await
        .unwrap();
    alice_kp.purge_now();

    // Subcase A (H-7a): Alice (locally pinned signed workspace) edits & saves with key rotation
    // while MITM returns HTTP 404 on manifest retrieve (`res_workspace_manifest`).
    // `unlock_manifest_with_mode` MUST fail closed with `WKEK_COMMITMENT_INVALID` and 0 rotates!
    let editor_alice = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook_a = editor_alice.attach_to_desktop_state(&desktop_alice);
    let io_alice = Arc::new(EditorIoService::new());
    let _io_hook_a = io_alice.attach_to_desktop_state(&desktop_alice);
    let opened_a = io_alice
        .open_editable_document(
            &desktop_alice,
            &editor_alice,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: created.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid_alice),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    editor_alice
        .apply_edit(
            &desktop_alice,
            EditorApplyEditRequest {
                document_session_id: opened_a.document.document_session_id,
                operation: EditorEditOperation::SetDocxParagraphs {
                    paragraphs: vec!["h7a manifest-404 strip attempt".to_owned()],
                },
            },
        )
        .unwrap();

    h.counters.reset();
    h.set_body_interceptor(|method, path_and_query, req_body| {
        if method == "POST"
            && path_and_query == "/v1/keys/envelopes/retrieve"
            && req_body.contains(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            return Some((
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "NOT_FOUND", "message": "simulated manifest 404 strip" } }),
            ));
        }
        None
    });
    h.advance_totp();
    desktop_alice
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&alice.totp_secret)),
        })
        .await
        .unwrap();
    let err_h7a = io_alice
        .save_document(
            &desktop_alice,
            &editor_alice,
            EditorSaveDocumentRequest {
                document_session_id: opened_a.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid_alice),
                rotate_key: true,
                additional_recipient_users: vec![],
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_h7a.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_eq!(h.counters.rotate(), 0);
    h.clear_body_interceptor();

    // Subcase B (H-7b): Unpinned workspace Admin Bob edits the restricted doc and attempts a
    // key-rotating save adding classical Carol while MITM returns HTTP 404 on manifest retrieve.
    // Even with `manifest_ctx == None`, `collect_target_device_pubkeys` MUST verify the signed
    // `WkekEpochCommitment` (`StrictPqHybrid`) and reject classical Carol with
    // `PQ_HYBRID_KEM_REQUIRED` and 0 rotates!
    assert!(
        WorkspaceStateStore::from_session_store(&SessionStore::new(bob.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap()
            .is_none(),
        "Bob must start with zero local workspace pins"
    );
    let (desktop_bob, _spy_b, sid_bob) = h.build_desktop_state(&bob).await;
    let editor_bob = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook_b = editor_bob.attach_to_desktop_state(&desktop_bob);
    let io_bob = Arc::new(EditorIoService::new());
    let _io_hook_b = io_bob.attach_to_desktop_state(&desktop_bob);
    let opened_b = io_bob
        .open_editable_document(
            &desktop_bob,
            &editor_bob,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: created.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid_bob),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    editor_bob
        .apply_edit(
            &desktop_bob,
            EditorApplyEditRequest {
                document_session_id: opened_b.document.document_session_id,
                operation: EditorEditOperation::SetDocxParagraphs {
                    paragraphs: vec!["h7b unpinned strict-pq check".to_owned()],
                },
            },
        )
        .unwrap();

    // Remove Bob's local workspace state if `open_editable_document` created one so Bob stays
    // strictly unpinned entering Branch A!
    let bob_ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(bob.config_dir.clone()));
    let bob_ws_path = bob_ws_store.state_path(&WorkspaceId::new(&ws_id).unwrap());
    if bob_ws_path.exists() {
        std::fs::remove_file(&bob_ws_path).unwrap();
    }

    h.counters.reset();
    h.set_body_interceptor(|method, path_and_query, req_body| {
        if method == "POST"
            && path_and_query == "/v1/keys/envelopes/retrieve"
            && req_body.contains(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            return Some((
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "NOT_FOUND", "message": "simulated manifest 404" } }),
            ));
        }
        None
    });
    h.advance_totp();
    desktop_bob
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.totp_code(&bob.totp_secret)),
        })
        .await
        .unwrap();
    let err_h7b = io_bob
        .save_document(
            &desktop_bob,
            &editor_bob,
            EditorSaveDocumentRequest {
                document_session_id: opened_b.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(sid_bob),
                rotate_key: true,
                additional_recipient_users: vec![carol_classical.user_id.clone()],
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_h7b.ipc_code(), ERR_PQ_HYBRID_KEM_REQUIRED);
    assert_eq!(h.counters.rotate(), 0);

    // Subcase C (H-7b 403 cross-check): Unpinned workspace Admin Bob with manifest 404 AND
    // `GET /authority` returning 403 MUST fail closed with `WORKSPACE_AUTHORITY_INVALID`!
    h.counters.reset();
    h.set_body_interceptor(|method, path_and_query, req_body| {
        if method == "POST"
            && path_and_query == "/v1/keys/envelopes/retrieve"
            && req_body.contains(WORKSPACE_MANIFEST_RESOURCE_ID)
        {
            return Some((
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "NOT_FOUND", "message": "simulated manifest 404" } }),
            ));
        }
        if method == "GET" && path_and_query.ends_with("/authority") {
            return Some((
                StatusCode::FORBIDDEN,
                json!({ "error": { "code": "FORBIDDEN", "message": "simulated authority 403 strip" } }),
            ));
        }
        None
    });
    let err_h7c = io_bob
        .save_document(
            &desktop_bob,
            &editor_bob,
            EditorSaveDocumentRequest {
                document_session_id: opened_b.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(sid_bob),
                rotate_key: true,
                additional_recipient_users: vec![carol_classical.user_id],
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_h7c.ipc_code(), ERR_WORKSPACE_AUTHORITY_INVALID);
    assert_eq!(h.counters.rotate(), 0);
    h.clear_body_interceptor();
}

// ---------------------------------------------------------------------------
// T14 (Round-1 M-7): `verify_workspace_wkek_commitment_for_share` Verifies
// `prev_commitment_hash` Linkage (Delta == 1 and Multi-Version Intermediate Links)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t14_r1_m7_verify_wkek_commitment_for_share_rejects_broken_prev_link() {
    let h = TestHarness::start_with_dpop(false).await;
    let alice = h
        .create_actor("alice_t14_r1", "dev_alice_t14", true, false)
        .await;
    let bob = h
        .create_actor("bob_t14_r1", "dev_bob_t14", true, false)
        .await;
    let carol = h
        .create_actor("carol_t14_r1", "dev_carol_t14", true, false)
        .await;

    let ws_id = h
        .create_signed_workspace(&alice, "R1 M7 PrevHash WS", true)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop_alice, _spy_a, sid_alice) = h.build_desktop_state(&alice).await;
    let created = create_office_document_inner(
        &desktop_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "m7_shared_doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    // Bob lists workspace entries so Bob locally pins `highest_wk_version = 1` and
    // `last_wkek_commitment_hash_hex = comm1_hash`.
    let (desktop_bob, _spy_b, _sid_bob) = h.build_desktop_state(&bob).await;
    let _ = desktop_bob
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    let bob_pin_v1 =
        WorkspaceStateStore::from_session_store(&SessionStore::new(bob.config_dir.clone()))
            .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
            .unwrap()
            .unwrap();
    assert_eq!(bob_pin_v1.security_pin.highest_wk_version, Some(1));
    assert!(
        bob_pin_v1
            .security_pin
            .last_wkek_commitment_hash_hex
            .is_some()
    );

    // Alice rotates WKEK twice (`v1 -> v2 -> v3`) while Bob stays pinned at `v1`.
    for expected_ver in [2u32, 3u32] {
        h.advance_totp();
        desktop_alice
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(h.totp_code(&alice.totp_secret)),
            })
            .await
            .unwrap();
        let rot = rotate_workspace_wkek_inner(
            &desktop_alice,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_id.clone(),
                require_pq: true,
                confirm_revoked_signer: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid_alice),
            },
        )
        .await
        .unwrap();
        assert_eq!(rot.new_wk_version, expected_ver);
    }

    // Fetch genuine v2 commitment directly from upstream server, then construct a validly-signed
    // copy of v2 (signed by Alice's real active device key!) whose ONLY defect is a broken
    // `prev_commitment_hash = [0x55; 32]` that does not chain to Bob's pinned v1 hash.
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_sess = alice_store.load_for_server(&h.proxy_url).unwrap();
    let upstream_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let real_v2_dto = upstream_api
        .get_wkek_commitment(
            &alice_sess.access_token,
            &WorkspaceId::new(&ws_id).unwrap(),
            Some(2),
        )
        .await
        .unwrap();
    let mut broken_v2_comm = real_v2_dto.to_commitment().unwrap();
    broken_v2_comm.prev_commitment_hash = [0x55; 32];
    let alice_ks = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let alice_reg = PurgeRegistry::new();
    let alice_kp = alice_reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.dev_passphrase), &alice_reg)
            .unwrap(),
    );
    let forged_transcript =
        veil_crypto::encode_wkek_epoch_commitment_transcript(&broken_v2_comm).unwrap();
    let forged_sig = alice_kp
        .with_lock(|kp| kp.sign_ed25519(&forged_transcript))
        .unwrap();
    alice_kp.purge_now();
    broken_v2_comm.signature = forged_sig;
    let broken_v2_hash = broken_v2_comm.commitment_hash().unwrap();
    let broken_v2_input = WkekEpochCommitmentInputDto::from_commitment(&broken_v2_comm);
    let mut broken_v2_dto = real_v2_dto;
    broken_v2_dto.prev_commitment_hash_hex = broken_v2_input.prev_commitment_hash_hex;
    broken_v2_dto.signature_b64 = broken_v2_input.signature_b64;
    broken_v2_dto.commitment_hash_hex = hex::encode(broken_v2_hash);
    let broken_v2_json = serde_json::to_value(&broken_v2_dto).unwrap();

    // Subcase A (`delta == 1`): MITM serves validly-signed `broken_v2` as head commitment on
    // `GET /wkek-commitment`. `verify_workspace_wkek_commitment_for_share` MUST reject broken
    // `prev_commitment_hash`!
    h.counters.reset();
    let broken_v2_a = broken_v2_json.clone();
    h.set_body_interceptor(move |method, path_and_query, _| {
        if method == "GET" && path_and_query.ends_with("/wkek-commitment") {
            return Some((StatusCode::OK, broken_v2_a.clone()));
        }
        None
    });
    let err_delta1 = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_delta1.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert!(
        err_delta1.to_string().contains("prev_commitment_hash"),
        "expected prev_commitment_hash linkage rejection, got {err_delta1}"
    );
    assert_eq!(h.counters.share(), 0);

    // Subcase B (`delta == 2` intermediate link): Head v3 passes through honestly, but MITM
    // tampers intermediate `GET /wkek-commitment?wk_version=2` so `v2.prev_commitment_hash != pin_v1`.
    // MUST fail closed with `WKEK_COMMITMENT_INVALID` and 0 `/share` calls!
    h.counters.reset();
    let broken_v2_b = broken_v2_json;
    h.set_body_interceptor(move |method, path_and_query, _| {
        if method == "GET" && path_and_query.ends_with("/wkek-commitment?wk_version=2") {
            return Some((StatusCode::OK, broken_v2_b.clone()));
        }
        None
    });
    let err_delta2 = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err_delta2.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert!(
        err_delta2.to_string().contains("prev_commitment_hash"),
        "expected intermediate prev_commitment_hash rejection, got {err_delta2}"
    );
    assert_eq!(h.counters.share(), 0);
    h.clear_body_interceptor();

    // Control: With MITM cleared, Bob walks genuine `v1 -> v2 -> v3` and shares cleanly!
    h.counters.reset();
    let shared_ok = desktop_bob
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            recipient_user_id: carol.user_id,
            role: "viewer".to_owned(),
            device_id: Some(bob.device_id),
        })
        .await
        .unwrap();
    assert_eq!(shared_ok.shared_envelopes, 1);
    assert_eq!(shared_ok.pq_protected_devices, 1);
    assert_eq!(h.counters.share(), 1);
}
