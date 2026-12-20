//! ADR-005 Story 3 (GitHub Issue #184) — Opaque-Box E2E Desktop Rust Suite (F21 Desktop + F23).
//!
//! 100% self-contained integration & adversarial MITM suite exercising real in-process
//! `veil-server` (`require_device_pop: true`), real `NextcloudSyncBackend` wrapped in
//! `SpyStorageBackend`, a programmable Axum MITM proxy with atomic request counters and
//! deterministic mid-`.await` hooks, and real `DesktopAppState` + IPC `_inner` handlers.
//!
//! Tier map (15 tests):
//! - Tier 1 (`t1_*`): 6 happy-path tests (1 F21 Desktop + 5 F23)
//! - Tier 2 (`t2_*`): 7 adversarial / boundary / `ContinuityGuard` tests (1 F21 Desktop + 6 F23)
//! - Tier 3 (`t3_*`): 2 multi-actor / cross-feature E2E narratives (covering Desktop parts of T4-05/T4-06/T4-07)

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
use sha2::Digest as _;
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    Cli, CliClock, DeviceRosterStatementInputDto, ERR_DEVICE_PAIRING_SAS_MISMATCH,
    ERR_DEVICE_ROSTER_EQUIVOCATION, ERR_DEVICE_ROSTER_ROLLBACK, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_IDENTITY_KEY_MISMATCH, ERR_PQ_HYBRID_KEM_REQUIRED, ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_WKEK_COMMITMENT_INVALID, ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
    ERR_WORKSPACE_AUTHORITY_INVALID, EncryptedAccountRootKeystore, EncryptedDeviceKeystore,
    ScriptedSecretInput, SecretText, SessionStore, VeilApiClient, WORKSPACE_MANIFEST_RESOURCE_ID,
    WorkspaceStateStore, run_cli_with_io_and_clock,
};
use veil_core::dpop::{build_device_self_pop_transcript, device_self_pop_kem_alg_id};
use veil_core::{DeviceId, DeviceKeyAlgorithm, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    Ed25519SigningKey, EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, PayloadKey,
    PurgeRegistry, RosterDeviceStatus, UnsignedDeviceRosterStatement, WorkspaceManifest,
    WrappedWorkspaceKeyLink, compute_device_pairing_sas, generate_symmetric_key,
    hash_device_roster_statement, sign_device_roster_statement,
};
use veil_desktop::{
    ApprovePairedDeviceRequest, CreateOfficeDocumentRequest, CreateWikiPageRequest,
    CreateWorkspaceFolderRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DisplayProtectionConfig, DisplayProtectionEnforcement, DisplayProtectionManager,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ListAccountDevicesRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OfficeDocumentFormat, OpenDocumentSessionRequest,
    RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest, SessionLifecycleStatus,
    ShareDocumentWithUserRequest, StorageBackendConfig, SwitchWorkspaceRequest, UnlockVaultRequest,
    VerifyTotpRequest, WorkspaceSyncManager, approve_paired_device_inner,
    create_office_document_inner, create_workspace_folder_inner, list_account_devices_inner,
    revoke_account_device_inner, rotate_workspace_wkek_inner, wiki_create_page_inner,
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
// Programmable Axum MITM Proxy + Mid-`.await` Hook + Spy Storage Backend
// ---------------------------------------------------------------------------

type ResponseMutator = Arc<dyn Fn(&str, &str, Value) -> Value + Send + Sync>;
type OneShotHttpHook = (String, String, Box<dyn FnOnce() + Send + 'static>);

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
    one_shot_hook: Arc<Mutex<Option<OneShotHttpHook>>>,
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

    let fired_hook = {
        let mut guard = state.one_shot_hook.lock().unwrap();
        let matches = guard
            .as_ref()
            .is_some_and(|(m, p, _)| m == method.as_str() && p == &path_only);
        if matches {
            guard.take().map(|(_, _, f)| f)
        } else {
            None
        }
    };
    if let Some(hook) = fired_hook {
        hook();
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

    fn reset(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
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
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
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

fn new_display_protection_manager() -> Arc<DisplayProtectionManager> {
    Arc::new(
        DisplayProtectionManager::new(DisplayProtectionConfig {
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "linux".to_owned(),
            ..DisplayProtectionConfig::default()
        })
        .unwrap(),
    )
}

fn assert_no_secret_leak(err: &DesktopError, forbidden: &[&str]) {
    let display = err.to_string();
    let dto_json = serde_json::to_string(&err.to_ipc_dto()).unwrap();
    for secret in forbidden {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !display.contains(secret),
            "DesktopError Display leaked forbidden secret `{secret}`: {display}"
        );
        assert!(
            !dto_json.contains(secret),
            "IpcErrorDto JSON leaked forbidden secret `{secret}`: {dto_json}"
        );
    }
}

#[derive(Clone)]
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
    one_shot_hook: Arc<Mutex<Option<OneShotHttpHook>>>,
    captured_rotates: Arc<Mutex<Vec<Value>>>,
    sync_root: TempDir,
    work_dir: TempDir,
    clock: Arc<TestClock>,
    fast_kdf: KdfParams,
}

impl TestHarness {
    async fn start() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let mut cfg = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "7c".repeat(32))
        })
        .unwrap();
        cfg.argon2 = Argon2Config::fast_for_tests();
        cfg.totp_encryption_key = SecretBytes32::new([0x7c; 32]);
        cfg.using_dev_totp_key = false;
        cfg.admin_bootstrap_token = Some(veil_server::SecretString::new(
            "story-184-e2e-desktop-bootstrap-32".to_owned(),
        ));
        cfg.access_token_ttl_secs = 3600;
        cfg.refresh_token_ttl_secs = 7200;
        cfg.step_up_ttl_secs = 300;
        cfg.capability_claim_ttl_secs = 600;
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
        let one_shot_hook: Arc<Mutex<Option<OneShotHttpHook>>> = Arc::new(Mutex::new(None));
        let captured_rotates: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let proxy_state = MitmProxyState {
            upstream_base_url: server_url.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            counters: counters.clone(),
            mutator: mutator.clone(),
            one_shot_hook: one_shot_hook.clone(),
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
            one_shot_hook,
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

    fn arm_http_hook<F>(&self, method: &str, path: &str, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        *self.one_shot_hook.lock().unwrap() =
            Some((method.to_owned(), path.to_owned(), Box::new(f)));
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
            "story184e2e@veil.test".to_owned(),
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

        let pair_json = if classical_only {
            // Enroll a classical X25519 device WITH valid Ed25519 self-PoP (works under require_device_pop=true)
            let store = SessionStore::new(dev2_dir.clone());
            let sess = store.load_for_server(&self.proxy_url).unwrap();
            let api = VeilApiClient::new(&self.proxy_url)
                .unwrap()
                .with_clock(self.cli_clock());
            self.advance_totp();
            let step_code = self.totp_code(&actor.totp_secret);
            let step = api
                .totp_verify(&sess.access_token, &SecretText::new(&step_code))
                .await
                .unwrap();

            let x25519_pk = [0x29u8; 32];
            let dpop_sk = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
            let dpop_pk = dpop_sk.verifying_key().unwrap();
            let ts = self.clock.now().timestamp();
            let nonce = [0x41u8; 16];
            let access_sha: [u8; 32] =
                sha2::Sha256::digest(sess.access_token.expose_secret().as_bytes()).into();
            let step_sha: [u8; 32] =
                sha2::Sha256::digest(step.step_up_token.expose_secret().as_bytes()).into();
            let transcript = build_device_self_pop_transcript(
                &actor.user_id,
                new_device_id,
                device_self_pop_kem_alg_id(DeviceKeyAlgorithm::X25519),
                &x25519_pk,
                &[],
                dpop_pk.as_bytes(),
                &access_sha,
                &step_sha,
                ts,
                &nonce,
            );
            let sig = dpop_sk.sign(&transcript).unwrap();
            let b64 = |bytes: &[u8]| {
                const TABLE: &[u8; 64] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut out = String::new();
                for chunk in bytes.chunks(3) {
                    let b0 = u32::from(chunk[0]);
                    let b1 = if chunk.len() > 1 {
                        u32::from(chunk[1])
                    } else {
                        0
                    };
                    let b2 = if chunk.len() > 2 {
                        u32::from(chunk[2])
                    } else {
                        0
                    };
                    let n = (b0 << 16) | (b1 << 8) | b2;
                    out.push(TABLE[((n >> 18) & 63) as usize] as char);
                    out.push(TABLE[((n >> 12) & 63) as usize] as char);
                    out.push(if chunk.len() > 1 {
                        TABLE[((n >> 6) & 63) as usize] as char
                    } else {
                        '='
                    });
                    out.push(if chunk.len() > 2 {
                        TABLE[(n & 63) as usize] as char
                    } else {
                        '='
                    });
                }
                out
            };
            let x25519_b64 = b64(&x25519_pk);
            let dpop_pk_b64 = b64(dpop_pk.as_bytes());
            let nonce_b64 = b64(&nonce);
            let sig_b64 = b64(sig.as_bytes());
            let enrolled = api
                .enroll_device_with_self_pop(
                    &sess.access_token,
                    Some(&step.step_up_token),
                    &DeviceId::new(new_device_id).unwrap(),
                    &x25519_b64,
                    Some("x25519"),
                    None,
                    Some(veil_cli::DeviceSelfPopProof {
                        public_key_ed25519_b64: &dpop_pk_b64,
                        ts_unix_secs: ts,
                        nonce_b64: &nonce_b64,
                        sig_b64: &sig_b64,
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(enrolled.status, "pending_approval");
            let sas = compute_device_pairing_sas(
                &actor.user_id,
                new_device_id,
                veil_crypto::RosterKemAlgorithm::X25519,
                &x25519_pk,
                &[],
                &dpop_pk,
            )
            .unwrap();
            json!({ "pairing_sas": sas })
        } else {
            self.advance_totp();
            let pair_totp = self.totp_code(&actor.totp_secret);
            let mut init_in = ScriptedSecretInput::from_stdin_lines([new_dev_pass, &pair_totp]);
            self.run_cli(
                &dev2_dir,
                &[
                    "--json",
                    "device",
                    "pair-init",
                    "--device-id",
                    new_device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut init_in,
            )
            .await
        };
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

    async fn build_desktop_state_opts(
        &self,
        actor: &Actor,
        unlock_vault: bool,
    ) -> (
        Arc<DesktopAppState>,
        Arc<SpyStorageBackend<NextcloudSyncBackend>>,
        Uuid,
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
        if unlock_vault {
            let _ = state
                .unlock_vault(UnlockVaultRequest {
                    passphrase: SecretText::new(actor.dev_passphrase.clone()),
                    device_id: Some(actor.device_id.clone()),
                })
                .await
                .unwrap();
        }
        let session_id = session.session_id.unwrap();
        (state, spy, session_id)
    }

    async fn build_desktop_state(
        &self,
        actor: &Actor,
    ) -> (
        Arc<DesktopAppState>,
        Arc<SpyStorageBackend<NextcloudSyncBackend>>,
        Uuid,
    ) {
        self.build_desktop_state_opts(actor, true).await
    }

    async fn refresh_step_up(&self, state: &DesktopAppState, totp_secret: &str) {
        self.advance_totp();
        let code = self.totp_code(totp_secret);
        let _ = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
    }

    /// Commits a v2 manifest with a forged `key_chain` using a valid signed
    /// `BlobFreshnessCommitment` (returning the original honest `WorkspaceManifest` so step 5(b)
    /// can restore it at the next revision), ensuring Story 4 blob freshness passes while
    /// Story 3 Path B catches the forged `key_chain` with `WKEK_COMMITMENT_INVALID`.
    async fn commit_forged_v2_manifest_key_chain(
        &self,
        actor: &Actor,
        ws_id: &str,
    ) -> WorkspaceManifest {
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
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), kp.clone());
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let ws_core = WorkspaceId::new(ws_id).unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let exch = api
            .create_exchange_session(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                None,
            )
            .await
            .unwrap();
        let retrieved = api
            .retrieve_key_envelopes(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                exch.exchange_session_id,
                &exch.retrieval_nonce,
                None,
            )
            .await
            .unwrap();
        let env = veil_cli::envelope_codec::find_active_device_envelope(
            &retrieved.envelopes,
            &actor.device_id,
            2,
        )
        .unwrap();
        let (real_wkek2, cipher2) = kp
            .with_lock(|k| {
                veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                    env,
                    k,
                    ws_id,
                    &actor.device_id,
                    2,
                    MemoryLockPolicy::BestEffort,
                )
            })
            .unwrap();

        let crypto_ws = ws_core.to_crypto_id().unwrap();
        let storage_ws = ws_core.to_storage_id().unwrap();
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        nc.mount_workspace(&storage_ws).await.unwrap();
        let old_addr = BlobAddress::new(
            storage_ws.clone(),
            veil_storage::BlobId::new(&retrieved.current_blob_id).unwrap(),
        );
        let (raw_honest, _) = nc
            .get_blob(&old_addr)
            .await
            .unwrap()
            .into_bytes_bounded(8 * 1024 * 1024)
            .await
            .unwrap();
        let pk2 = PayloadKey::from_secret_buffer(real_wkek2.try_clone().unwrap()).unwrap();
        let honest_manifest = EncryptedWorkspaceManifest::from_bytes(&raw_honest)
            .unwrap()
            .open(
                &crypto_ws,
                &pk2,
                veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
            )
            .unwrap();

        let fake_wkek1 = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
        let fake_link =
            WrappedWorkspaceKeyLink::wrap(&fake_wkek1, &real_wkek2, ws_id, 1, 2, cipher2).unwrap();
        let mut forged = honest_manifest.clone();
        forged.key_chain.clear();
        forged.record_wkek_link(fake_link).unwrap();
        let effective_ts = self.clock.now().max(forged.created_at);
        forged.bump_revision(effective_ts).unwrap();
        let forged_rev = forged.revision;
        let forged_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &forged,
            cipher2,
            &pk2,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();

        let forged_blob_name = veil_crypto::OpaqueBlobName::random();
        let forged_addr = BlobAddress::new(
            storage_ws,
            veil_storage::BlobId::new(forged_blob_name.as_str()).unwrap(),
        );
        nc.put_blob_atomic(
            &forged_addr,
            BlobStream::from_bytes(forged_bytes.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

        let auth_chain = api
            .get_workspace_authority(&sess.access_token, &ws_core, None)
            .await
            .unwrap();
        let latest_auth_seq = auth_chain.statements.last().unwrap().authority_seq;
        let roster_resp = api
            .get_historical_signer_roster(
                &sess.access_token,
                &ws_core,
                &UserId::new(&actor.user_id).unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        let latest_roster = roster_resp.statements.last().unwrap();
        let prev_sha = if retrieved.current_revision.is_some() {
            veil_cli::sha256_bytes(&raw_honest)
        } else {
            [0u8; 32]
        };
        let forged_sha = veil_cli::sha256_bytes(&forged_bytes);
        let signed_comm = veil_cli::build_signed_blob_commitment(
            &kp,
            &ws_core,
            &manifest_res,
            retrieved.current_key_version,
            forged_rev,
            forged_blob_name.as_str(),
            forged_sha,
            prev_sha,
            &actor.user_id,
            &dev_id,
            veil_cli::CallerCommitmentSignerCoords {
                authority_seq: latest_auth_seq,
                signer_root_generation: latest_roster.root_generation,
                signer_roster_seq: latest_roster.roster_seq,
            },
        )
        .unwrap();
        // Simulate a compromised server advancing the manifest pointer to the forged stale-epoch blob
        // (HTTP POST .../commitment is now rightly blocked by M-3 `409 WKEK_EPOCH_STALE`).
        let expected_sha = retrieved.current_revision.map(|_| prev_sha);
        self.key_vault
            .commit_resource_blob(veil_server::keys::CommitResourceBlobInput {
                workspace_id: ws_core.clone(),
                resource_id: manifest_res.clone(),
                expected_blob_id: veil_storage::BlobId::new(&retrieved.current_blob_id).unwrap(),
                expected_key_version: retrieved.current_key_version,
                expected_blob_sha256: expected_sha,
                expected_revision: retrieved.current_revision,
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
                now: self.clock.now(),
            })
            .await
            .unwrap();
        kp.purge_now();

        honest_manifest
    }

    async fn restore_honest_v2_manifest_signed(
        &self,
        actor: &Actor,
        ws_id: &str,
        mut honest_manifest: WorkspaceManifest,
    ) {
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
        let kp = reg.register_secret(
            ks.unlock(&SecretText::new(&actor.dev_passphrase), &reg)
                .unwrap(),
        );
        api.set_dpop_signer(DeviceId::new(&actor.device_id).unwrap(), kp.clone());
        self.advance_totp();
        let step_code = self.totp_code(&actor.totp_secret);
        let step_resp = api
            .totp_verify(&sess.access_token, &SecretText::new(&step_code))
            .await
            .unwrap();
        let ws_core = WorkspaceId::new(ws_id).unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let exch = api
            .create_exchange_session(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                None,
            )
            .await
            .unwrap();
        let retrieved = api
            .retrieve_key_envelopes(
                &sess.access_token,
                Some(&step_resp.step_up_token),
                &ws_core,
                &manifest_res,
                &dev_id,
                exch.exchange_session_id,
                &exch.retrieval_nonce,
                None,
            )
            .await
            .unwrap();
        let env = veil_cli::envelope_codec::find_active_device_envelope(
            &retrieved.envelopes,
            &actor.device_id,
            2,
        )
        .unwrap();
        let (real_wkek2, cipher2) = kp
            .with_lock(|k| {
                veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                    env,
                    k,
                    ws_id,
                    &actor.device_id,
                    2,
                    MemoryLockPolicy::BestEffort,
                )
            })
            .unwrap();
        let pk2 = PayloadKey::from_secret_buffer(real_wkek2).unwrap();
        let crypto_ws = ws_core.to_crypto_id().unwrap();
        let storage_ws = ws_core.to_storage_id().unwrap();
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        nc.mount_workspace(&storage_ws).await.unwrap();
        let current_addr = BlobAddress::new(
            storage_ws.clone(),
            veil_storage::BlobId::new(&retrieved.current_blob_id).unwrap(),
        );
        let (raw_current, _) = nc
            .get_blob(&current_addr)
            .await
            .unwrap()
            .into_bytes_bounded(8 * 1024 * 1024)
            .await
            .unwrap();

        let next_rev = retrieved
            .current_revision
            .unwrap_or(honest_manifest.revision)
            + 1;
        while honest_manifest.revision < next_rev {
            let effective_ts = self.clock.now().max(honest_manifest.created_at);
            honest_manifest.bump_revision(effective_ts).unwrap();
        }
        let restored_bytes = EncryptedWorkspaceManifest::seal(
            &crypto_ws,
            &honest_manifest,
            cipher2,
            &pk2,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        let restored_blob_name = veil_crypto::OpaqueBlobName::random();
        let restored_addr = BlobAddress::new(
            storage_ws,
            veil_storage::BlobId::new(restored_blob_name.as_str()).unwrap(),
        );
        nc.put_blob_atomic(
            &restored_addr,
            BlobStream::from_bytes(restored_bytes.clone()),
            WriteCondition::IfNotExists,
        )
        .await
        .unwrap();

        let auth_chain = api
            .get_workspace_authority(&sess.access_token, &ws_core, None)
            .await
            .unwrap();
        let latest_auth_seq = auth_chain.statements.last().unwrap().authority_seq;
        let roster_resp = api
            .get_historical_signer_roster(
                &sess.access_token,
                &ws_core,
                &UserId::new(&actor.user_id).unwrap(),
                None,
                None,
            )
            .await
            .unwrap();
        let latest_roster = roster_resp.statements.last().unwrap();
        let prev_sha = veil_cli::sha256_bytes(&raw_current);
        let restored_sha = veil_cli::sha256_bytes(&restored_bytes);
        let signed_comm = veil_cli::build_signed_blob_commitment(
            &kp,
            &ws_core,
            &manifest_res,
            retrieved.current_key_version,
            honest_manifest.revision,
            restored_blob_name.as_str(),
            restored_sha,
            prev_sha,
            &actor.user_id,
            &dev_id,
            veil_cli::CallerCommitmentSignerCoords {
                authority_seq: latest_auth_seq,
                signer_root_generation: latest_roster.root_generation,
                signer_roster_seq: latest_roster.roster_seq,
            },
        )
        .unwrap();
        let expected_sha = retrieved.current_revision.map(|_| prev_sha);
        self.key_vault
            .commit_resource_blob(veil_server::keys::CommitResourceBlobInput {
                workspace_id: ws_core.clone(),
                resource_id: manifest_res.clone(),
                expected_blob_id: veil_storage::BlobId::new(&retrieved.current_blob_id).unwrap(),
                expected_key_version: retrieved.current_key_version,
                expected_blob_sha256: expected_sha,
                expected_revision: retrieved.current_revision,
                new_blob_id: veil_storage::BlobId::new(restored_blob_name.as_str()).unwrap(),
                new_blob_sha256: restored_sha,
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
                now: self.clock.now(),
            })
            .await
            .unwrap();
        kp.purge_now();
    }
}

// ============================================================================
// TIER 1 — HAPPY PATH (6 tests: 1 F21 Desktop + 5 F23)
// ============================================================================

#[tokio::test]
async fn t1_f21_desktop_office_wiki_editor_save_pass_prepublish_gate_on_verified_active_epoch() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_f21", "dev_alice_t1_f21", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Desktop Active Gate", false)
        .await;
    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;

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

    spy.reset();
    h.counters.reset();

    // 1. Office .docx create passes §3.2.3 Path A gate
    let docx = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Quarterly Plan".to_owned(),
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
    .unwrap();
    assert_ne!(docx.resource_id, "");

    // 2. Wiki .md create passes §3.2.3 Path A gate
    let wiki = wiki_create_page_inner(
        &desktop,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/notes/handbook.md".to_owned(),
            initial_content: SecretText::new("# Handbook v1\nInitial content.\n".to_owned()),
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_ne!(wiki.resource_id, "");

    // 3. Editor open -> edit -> rotating save passes §3.2.3 Path A gate
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _eh = editor.attach_to_desktop_state(&desktop);
    let io = Arc::new(EditorIoService::new());
    let _ih = io.attach_to_desktop_state(&desktop);

    let opened = io
        .open_editable_document(
            &desktop,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let updated_text = "# Handbook v2\nVerified active epoch save.\n";
    let _ = editor
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: updated_text.to_owned(),
                },
            },
        )
        .unwrap();
    let saved = io
        .save_document(
            &desktop,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: vec![],
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(saved.rotated);
    assert!(spy.put_count() >= 3);
    assert!(h.counters.envelopes() >= 2);
    assert_eq!(h.counters.rotate(), 1);

    // 4. Re-open via open_document_session and verify plaintext SHA-256 matches
    let reopened = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: wiki.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(reopened.plaintext_sha256, saved.plaintext_sha256);
    assert_eq!(
        reopened.plaintext_bytes,
        u64::try_from(updated_text.len()).unwrap()
    );
    let _ = desktop.close_document_session(reopened.document_session_id);
}

#[tokio::test]
async fn t1_f23_desktop_list_account_devices_exposes_pending_approval_and_roster_verified() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_devlist", "dev_alice_main", true, false)
        .await;

    // Pair Device B (leaves pending_approval)
    let (_dev_b_dir, _sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_pending_b", "DevPass-B-2026!", false)
        .await;

    // Pair Device C, approve it, then revoke it via signed roster
    let (_dev_c_dir, sas_c) = h
        .pair_init_second_device(&alice, "dev_alice_revoked_c", "DevPass-C-2026!", false)
        .await;
    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    let _ = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_revoked_c".to_owned(),
            expected_sas_digest: sas_c,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_revoked_c".to_owned(),
            root_passphrase: Some(SecretText::new(alice.root_passphrase.clone())),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();

    let listed = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();

    let main_dev = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_main")
        .expect("main device present");
    assert_eq!(main_dev.status, "active");
    assert!(main_dev.roster_verified);
    assert!(main_dev.is_current_device);

    let pending_dev = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_pending_b")
        .expect("pending device present");
    assert_eq!(pending_dev.status, "pending_approval");
    assert!(!pending_dev.roster_verified);

    let revoked_dev = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_revoked_c")
        .expect("revoked device present");
    assert_eq!(revoked_dev.status, "revoked");
    assert!(!revoked_dev.roster_verified);
    assert!(revoked_dev.revoked_at.is_some());

    // Zero raw public key fields serialized in AccountDevicesDto JSON
    let dto_json = serde_json::to_string(&listed).unwrap();
    assert!(!dto_json.contains("public_key_b64"));
    assert!(!dto_json.contains("public_key_mlkem768_b64"));
    assert!(!dto_json.contains("public_key_ed25519_b64"));
}

#[tokio::test]
async fn t1_f23_desktop_approve_paired_device_activates_device_and_grants_workspaces() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_appr", "dev_alice_appr_a", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Pairing Grant WS", false)
        .await;

    let (desktop_a, _spy_a, session_a) = h.build_desktop_state(&alice).await;
    let created = create_office_document_inner(
        &desktop_a,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Shared Spec".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap();

    let dev_b_pass = "DevPass-Alice-DeviceB-2026!";
    let (dev_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_appr_b", dev_b_pass, false)
        .await;

    h.counters.reset();
    h.refresh_step_up(&desktop_a, &alice.totp_secret).await;
    let resp = approve_paired_device_inner(
        &desktop_a,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_appr_b".to_owned(),
            expected_sas_digest: sas_b.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap();

    assert_eq!(resp.device_id, "dev_alice_appr_b");
    assert_eq!(resp.status, "active");
    assert_eq!(resp.root_generation, 1);
    assert_eq!(resp.roster_seq, 2);
    assert_eq!(resp.pairing_sas, sas_b);
    assert_eq!(resp.granted_workspace_ids, vec![ws_id.clone()]);
    assert_eq!(h.counters.roster(), 1);
    assert_eq!(h.counters.manifest_share(), 1);

    // Device B logs into Desktop and opens the granted workspace & document cleanly
    let actor_b = Actor {
        device_id: "dev_alice_appr_b".to_owned(),
        config_dir: dev_b_dir,
        dev_passphrase: dev_b_pass.to_owned(),
        ..alice.clone()
    };
    let (desktop_b, _spy_b, _session_b) = h.build_desktop_state(&actor_b).await;
    let listing_b = desktop_b
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(actor_b.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(listing_b.authority_seq, Some(1));
    assert!(
        listing_b
            .entries
            .iter()
            .any(|e| e.resource_id.as_deref() == Some(created.resource_id.as_str()))
    );
    let opened_b = desktop_b
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: created.resource_id,
            device_id: Some(actor_b.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(opened_b.plaintext_bytes > 0);
    let _ = desktop_b.close_document_session(opened_b.document_session_id);
}

#[tokio::test]
async fn t1_f23_desktop_rsk_never_cached_in_unlocked_vault_ephemeral_per_operation() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_rsk", "dev_alice_rsk_a", true, false)
        .await;
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_rsk_b", "DevPass-B-Rsk!", false)
        .await;
    let (_c_dir, sas_c) = h
        .pair_init_second_device(&alice, "dev_alice_rsk_c", "DevPass-C-Rsk!", false)
        .await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;

    // 1. Approve Device B with correct root passphrase -> roster_seq == 2
    let resp_b = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_rsk_b".to_owned(),
            expected_sas_digest: sas_b,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(resp_b.roster_seq, 2);
    assert!(desktop.session_state().vault_unlocked);

    // 2. Approve Device C with WRONG root passphrase -> MUST fail closed (proving RSK_u not cached!)
    h.counters.reset();
    let wrong_pw = "CANARY-WRONG-ROOT-PASS-9999!";
    let err = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_rsk_c".to_owned(),
            expected_sas_digest: sas_c.clone(),
            root_passphrase: SecretText::new(wrong_pw.to_owned()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, DesktopError::Crypto(_)),
        "expected DesktopError::Crypto on wrong root passphrase, got {err:?}"
    );
    assert_eq!(h.counters.roster(), 0);
    assert_no_secret_leak(&err, &[&alice.root_passphrase, wrong_pw]);

    let devs_after_fail = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let dev_c = devs_after_fail
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_rsk_c")
        .unwrap();
    assert_eq!(dev_c.status, "pending_approval");

    // 3. Re-approve Device C with correct root passphrase -> succeeds (roster_seq == 3)
    let resp_c = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_rsk_c".to_owned(),
            expected_sas_digest: sas_c,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(resp_c.roster_seq, 3);
}

#[tokio::test]
async fn t1_f23_desktop_rotate_workspace_wkek_returns_confirmation_warning_then_succeeds_when_confirmed()
 {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_rot", "dev_alice_rot_1", true, false)
        .await;
    let bob = h
        .create_actor("bob_t1_rot", "dev_bob_rot_1", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Stale Confirm WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;
    // Pin v1 baseline locally on Alice's device
    let _ = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();

    // Bob rotates to v2, then revokes dev_bob_rot_1 via signed roster
    h.advance_totp();
    let bob_totp = h.totp_code(&bob.totp_secret);
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_totp]);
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

    // 1st rotate_workspace_wkek_inner without confirmation -> structured warning, 0 puts, 0 rotates
    spy.reset();
    h.counters.reset();
    h.captured_rotates.lock().unwrap().clear();
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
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
    let warn = err
        .to_ipc_dto()
        .stale_revoked_signer_warning
        .expect("structured warning required");
    assert_eq!(warn.workspace_id, ws_id);
    assert_eq!(warn.wk_version, 2);
    assert_eq!(warn.signer_user_id, bob.user_id);
    assert_eq!(warn.signer_device_id, bob.device_id);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(h.counters.rotate(), 0);

    // 2nd call with confirm_revoked_signer: Some(true) -> succeeds, mints v3, pins v3 locally
    let rotated = rotate_workspace_wkek_inner(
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
    assert_eq!(rotated.previous_wk_version, 2);
    assert_eq!(rotated.new_wk_version, 3);
    assert!(!rotated.wkek_stale);
    let captured = h.captured_rotates.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0]["wkek_commitment"]["wk_version"], json!(3));

    let ws_store =
        WorkspaceStateStore::from_session_store(&SessionStore::new(alice.config_dir.clone()));
    let pinned = ws_store
        .load_optional_v2(&WorkspaceId::new(&ws_id).unwrap())
        .unwrap()
        .expect("v2 pin present");
    assert_eq!(pinned.security_pin.highest_wk_version, Some(3));
}

#[tokio::test]
async fn t1_f23_desktop_structured_ipc_error_dtos_preserved_for_all_story184_codes() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t1_errs", "dev_alice_errs_1", true, false)
        .await;
    let bob = h
        .create_actor("bob_t1_errs", "dev_bob_errs_1", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "All Codes WS", true)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    let _ = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();

    let forbidden_secrets = [
        alice.password.as_str(),
        alice.dev_passphrase.as_str(),
        alice.root_passphrase.as_str(),
        alice.totp_secret.as_str(),
        alice.config_dir.to_str().unwrap(),
        h.sync_root.path().to_str().unwrap(),
    ];

    let check_story3_err = |err: &DesktopError, expected: &str| {
        assert_eq!(err.ipc_code(), expected);
        let dto = err.to_ipc_dto();
        assert_eq!(dto.code, expected);
        assert!(
            err.is_security_verification(),
            "{expected} must mark is_security_verification() == true"
        );
        let ser = serde_json::to_value(&dto).unwrap();
        assert_eq!(ser["code"], json!(expected));
        assert_no_secret_leak(err, &forbidden_secrets);
    };

    // 1. WORKSPACE_AUTHORITY_INVALID (strip authority chain)
    h.set_mutator(|method, path, mut body| {
        if method == "GET" && path.ends_with("/authority") {
            body["latest_authority_seq"] = json!(0);
            body["statements"] = json!([]);
        }
        body
    });
    let e1 = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "e1".to_owned(),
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
    check_story3_err(&e1, ERR_WORKSPACE_AUTHORITY_INVALID);
    h.clear_mutator();

    // 2. WKEK_COMMITMENT_INVALID (tamper wkek_key_commitment_hex)
    h.set_mutator(|method, path, mut body| {
        if method == "POST"
            && path == "/v1/keys/envelopes/retrieve"
            && let Some(comm) = body
                .get_mut("wkek_commitment")
                .and_then(Value::as_object_mut)
        {
            comm.insert(
                "wkek_key_commitment_hex".to_owned(),
                Value::String("ee".repeat(32)),
            );
        }
        body
    });
    let e2 = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "e2".to_owned(),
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
    check_story3_err(&e2, ERR_WKEK_COMMITMENT_INVALID);
    h.clear_mutator();

    // Capture honest seq=1 roster before approving Device B
    let captured_seq1: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_seq1);
    h.set_mutator(move |method, path, body| {
        if method == "GET" && path == "/v1/devices" {
            *cap_clone.lock().unwrap() = Some(body.clone());
        }
        body
    });
    let _ = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    h.clear_mutator();
    let seq1_devices_resp = captured_seq1.lock().unwrap().clone().unwrap();

    // Pair classical Device B for SAS mismatch + PQ_HYBRID_KEM_REQUIRED + pinning seq=2
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_errs_b", "DevPass-Errs-B!", true)
        .await;

    // 3. DEVICE_PAIRING_SAS_MISMATCH (wrong SAS)
    let bad_sas = format!(
        "{}{}",
        if sas_b.starts_with('A') { 'B' } else { 'A' },
        &sas_b[1..]
    );
    let e3 = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_errs_b".to_owned(),
            expected_sas_digest: bad_sas,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e3, ERR_DEVICE_PAIRING_SAS_MISMATCH);

    // 4. PQ_HYBRID_KEM_REQUIRED (approve classical device granting strict-PQ workspace)
    // Note: Step 5 commits roster_seq=2 (pinning Alice at seq=2!), then Step 7 fails with PQ_HYBRID_KEM_REQUIRED!
    let e4 = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_errs_b".to_owned(),
            expected_sas_digest: sas_b,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![ws_id.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e4, ERR_PQ_HYBRID_KEM_REQUIRED);

    // 5. IDENTITY_KEY_MISMATCH (substitute RPK in GET /v1/devices)
    let fake_rpk = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=".to_owned();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET" && path == "/v1/devices" {
            if let Some(ri) = body.get_mut("root_identity").and_then(Value::as_object_mut) {
                ri.insert(
                    "root_public_key_b64".to_owned(),
                    Value::String(fake_rpk.clone()),
                );
            }
            if let Some(rs) = body
                .get_mut("roster_statement")
                .and_then(Value::as_object_mut)
            {
                rs.insert("root_pk_b64".to_owned(), Value::String(fake_rpk.clone()));
            }
        }
        body
    });
    let e5 = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e5, ERR_IDENTITY_KEY_MISMATCH);
    h.clear_mutator();

    // 6. DEVICE_ROSTER_UNVERIFIED (inject rogue device into GET /v1/devices)
    h.set_mutator(|method, path, mut body| {
        if method == "GET"
            && path == "/v1/devices"
            && let Some(devs) = body.get_mut("devices").and_then(Value::as_array_mut)
            && let Some(first) = devs.first().cloned()
        {
            let mut rogue = first;
            rogue["device_id"] = json!("dev_rogue_mitm_injected");
            devs.push(rogue);
        }
        body
    });
    let e6 = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e6, ERR_DEVICE_ROSTER_UNVERIFIED);
    h.clear_mutator();

    // 7. DEVICE_ROSTER_ROLLBACK (replay genuine seq=1 roster_statement after pinning seq=2)
    let seq1_stmt = seq1_devices_resp["roster_statement"].clone();
    let seq1_devs = seq1_devices_resp["devices"].clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET" && path == "/v1/devices" {
            body["roster_statement"] = seq1_stmt.clone();
            body["roster_statements"] = json!([seq1_stmt.clone()]);
            body["devices"] = seq1_devs.clone();
        }
        body
    });
    let e7 = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e7, ERR_DEVICE_ROSTER_ROLLBACK);
    h.clear_mutator();

    // 8. DEVICE_ROSTER_EQUIVOCATION (sign DIFFERENT valid seq=2 statement with Alice's RSK_u)
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_root_ks = EncryptedAccountRootKeystore::load(
        &alice_store.root_keystore_path(&UserId::new(&alice.user_id).unwrap()),
    )
    .unwrap();
    let seq1_parsed: veil_cli::DeviceRosterStatementDto =
        serde_json::from_value(seq1_devices_resp["roster_statement"].clone()).unwrap();
    let seq1_domain = seq1_parsed.to_statement().unwrap();
    let seq1_hash = hash_device_roster_statement(&seq1_domain).unwrap();

    // Fetch current genuine seq=2 entries so the equivocating statement has valid entries + signature
    let captured_seq2: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap2 = Arc::clone(&captured_seq2);
    h.set_mutator(move |method, path, body| {
        if method == "GET" && path == "/v1/devices" {
            *cap2.lock().unwrap() = Some(body.clone());
        }
        body
    });
    let _ = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    h.clear_mutator();
    let seq2_resp = captured_seq2.lock().unwrap().clone().unwrap();
    let seq2_parsed: veil_cli::DeviceRosterStatementDto =
        serde_json::from_value(seq2_resp["roster_statement"].clone()).unwrap();
    let seq2_domain = seq2_parsed.to_statement().unwrap();
    let reg = PurgeRegistry::new();
    let equiv_stmt = alice_root_ks
        .with_unlocked_signing_key(
            &SecretText::new(&alice.root_passphrase),
            MemoryLockPolicy::BestEffort,
            &reg,
            |rsk| {
                Ok(sign_device_roster_statement(
                    UnsignedDeviceRosterStatement {
                        user_id: alice.user_id.clone(),
                        root_generation: seq2_domain.root_generation,
                        roster_seq: 2,
                        prev_hash: seq1_hash,
                        issued_at: seq2_domain.issued_at + 10,
                        entries: seq2_domain.entries.clone(),
                    },
                    rsk,
                )?)
            },
        )
        .unwrap();
    let equiv_hash_hex = hex::encode(hash_device_roster_statement(&equiv_stmt).unwrap());
    let equiv_in = DeviceRosterStatementInputDto::from_statement(&equiv_stmt);
    let mut equiv_dto = seq2_resp["roster_statement"].clone();
    equiv_dto["issued_at"] = json!(equiv_in.issued_at);
    equiv_dto["signature_b64"] = json!(equiv_in.signature_b64);
    equiv_dto["statement_hash_hex"] = json!(equiv_hash_hex);
    h.set_mutator(move |method, path, mut body| {
        if method == "GET" && path == "/v1/devices" {
            body["roster_statement"] = equiv_dto.clone();
            body["roster_statements"] = json!([equiv_dto.clone()]);
        }
        body
    });
    let e8 = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e8, ERR_DEVICE_ROSTER_EQUIVOCATION);
    h.clear_mutator();

    // 9. SIGNED_AUTHORITY_REQUIRED (revoke_account_device_inner without root_passphrase)
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let e9 = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_errs_b".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e9, ERR_SIGNED_AUTHORITY_REQUIRED);

    // 10. WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
    // First revoke classical dev_alice_errs_b cleanly so Alice has only PQ devices,
    // then Bob rotates to v2 & revokes dev_bob_errs_1.
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_errs_b".to_owned(),
            root_passphrase: Some(SecretText::new(alice.root_passphrase.clone())),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    h.advance_totp();
    let bob_t = h.totp_code(&bob.totp_secret);
    let mut bob_rot = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_t]);
    let _ = h
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_rot,
        )
        .await;
    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let e10 = rotate_workspace_wkek_inner(
        &desktop,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    check_story3_err(&e10, ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED);
    assert!(e10.to_ipc_dto().stale_revoked_signer_warning.is_some());
}

// ============================================================================
// TIER 2 — ADVERSARIAL / BOUNDARY / CONTINUITY GUARD (7 tests)
// ============================================================================

#[tokio::test]
async fn t2_f21_desktop_forged_wkek_and_revoked_active_signer_abort_all_write_paths_zero_envelopes()
{
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_gate", "dev_alice_t2_gate", true, false)
        .await;
    let bob = h
        .create_actor("bob_t2_gate", "dev_bob_t2_gate", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Gate Abort WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "admin").await;

    let (desktop, spy, session_id) = h.build_desktop_state(&alice).await;
    // Create & open an editable wiki page while healthy
    let wiki = wiki_create_page_inner(
        &desktop,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/notes/protected.md".to_owned(),
            initial_content: SecretText::new("# Protected\n".to_owned()),
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _eh = editor.attach_to_desktop_state(&desktop);
    let io = Arc::new(EditorIoService::new());
    let _ih = io.attach_to_desktop_state(&desktop);
    let opened = io
        .open_editable_document(
            &desktop,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = editor
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Modified under attack\n".to_owned(),
                },
            },
        )
        .unwrap();

    let forbidden = [
        alice.password.as_str(),
        alice.dev_passphrase.as_str(),
        alice.root_passphrase.as_str(),
    ];

    // Attack A: Forged wkek_key_commitment_hex -> ALL 4 write paths abort with 0 envelopes / 0 rotates / 0 puts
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
                Value::String("ab".repeat(32)),
            );
        }
        body
    });

    let e_office = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "blocked_office".to_owned(),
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
    assert_eq!(e_office.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_no_secret_leak(&e_office, &forbidden);

    let e_wiki = wiki_create_page_inner(
        &desktop,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/notes/blocked_wiki.md".to_owned(),
            initial_content: SecretText::new("blocked".to_owned()),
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
    assert_eq!(e_wiki.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_no_secret_leak(&e_wiki, &forbidden);

    let e_save = io
        .save_document(
            &desktop,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: vec![],
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e_save.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_no_secret_leak(&e_save, &forbidden);

    let e_folder = create_workspace_folder_inner(
        &desktop,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "blocked_folder".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_folder.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);
    assert_no_secret_leak(&e_folder, &forbidden);

    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(h.counters.rotate(), 0);
    assert_eq!(spy.put_count(), 0);
    h.clear_mutator();

    // Attack B: Bob rotates to v2 & revokes dev_bob_t2_gate; MITM lies wkek_epoch_status="active"
    h.advance_totp();
    let bob_t = h.totp_code(&bob.totp_secret);
    let mut bob_rot = ScriptedSecretInput::from_stdin_lines([&bob.dev_passphrase, &bob_t]);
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
            &mut bob_rot,
        )
        .await;
    h.revoke_device_via_signed_roster(&bob, &bob.device_id)
        .await;

    spy.reset();
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["wkek_epoch_status"] = json!("active");
        }
        body
    });

    let b_office = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "revoked_office".to_owned(),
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
    assert_eq!(b_office.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    let b_wiki = wiki_create_page_inner(
        &desktop,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/notes/revoked_wiki.md".to_owned(),
            initial_content: SecretText::new("revoked".to_owned()),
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
    assert_eq!(b_wiki.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    let b_save = io
        .save_document(
            &desktop,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: vec![],
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(b_save.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    let b_folder = create_workspace_folder_inner(
        &desktop,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id,
            parent_folder_path: "/".to_owned(),
            folder_name: "revoked_folder".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(b_folder.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(h.counters.rotate(), 0);
    assert_eq!(spy.put_count(), 0);
    h.clear_mutator();
}

#[test]
fn t2_f23_desktop_approve_paired_device_deny_unknown_fields_and_redacted_debug() {
    // Reject unknown fields across Story 3 IPC request DTOs
    assert!(
        serde_json::from_str::<ApprovePairedDeviceRequest>(
            r#"{"device_id":"dev_1","expected_sas_digest":"ABCD","root_passphrase":"pw","unexpected_field":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RotateWorkspaceWkekRequest>(
            r#"{"workspace_id":"ws_1","require_pq":true,"unexpected_field":true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RevokeAccountDeviceRequest>(
            r#"{"device_id":"dev_1","unexpected_field":"nope"}"#
        )
        .is_err()
    );

    // Valid request Debug MUST redact root_passphrase, expected_sas_digest, and expected_session_id UUID
    let canary_root = "CANARY_ROOT_PASSPHRASE_DEBUG_777";
    let canary_sas = "CANARY_SAS_DIGEST_8888";
    let canary_session = Uuid::new_v4();
    let raw = json!({
        "device_id": "dev_pair_dbg",
        "expected_sas_digest": canary_sas,
        "root_passphrase": canary_root,
        "workspace_ids_to_grant": ["ws_a"],
        "expected_session_id": canary_session.to_string(),
    });
    let req: ApprovePairedDeviceRequest = serde_json::from_value(raw).unwrap();
    let dbg = format!("{req:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(canary_root));
    assert!(!dbg.contains(canary_sas));
    assert!(!dbg.contains(&canary_session.to_string()));
}

#[tokio::test]
async fn t2_f23_desktop_approve_paired_device_expected_session_id_mismatch_and_vault_or_stepup_gates()
 {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_gates", "dev_alice_t2_gates", true, false)
        .await;
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_t2_gates_b", "DevPass-GatesB!", false)
        .await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    let forbidden = [
        alice.root_passphrase.as_str(),
        alice.dev_passphrase.as_str(),
    ];

    // 1. Mismatched expected_session_id -> SessionLocked
    h.counters.reset();
    let e_sess = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_gates_b".to_owned(),
            expected_sas_digest: sas_b.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(Uuid::new_v4()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_sess.ipc_code(), "session_locked");
    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.manifest_share(), 0);
    assert_no_secret_leak(&e_sess, &forbidden);

    // 2. Expired TOTP step-up (step_up_ttl_secs = 300 -> advance 301s) -> TotpRequired
    h.clock.advance_secs(301);
    h.counters.reset();
    let e_totp = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_gates_b".to_owned(),
            expected_sas_digest: sas_b.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_totp.ipc_code(), "totp_required");
    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.manifest_share(), 0);
    assert_no_secret_leak(&e_totp, &forbidden);

    // 3. Authenticated + fresh step-up WITHOUT unlock_vault -> VaultLocked
    let (desktop_locked_vault, _spy2, session_id2) =
        h.build_desktop_state_opts(&alice, false).await;
    h.counters.reset();
    let e_vault = approve_paired_device_inner(
        &desktop_locked_vault,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_gates_b".to_owned(),
            expected_sas_digest: sas_b,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id2),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_vault.ipc_code(), "vault_locked");
    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.manifest_share(), 0);
    assert_no_secret_leak(&e_vault, &forbidden);

    // Device B remains pending_approval
    let devs = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let dev_b = devs
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t2_gates_b")
        .unwrap();
    assert_eq!(dev_b.status, "pending_approval");
}

#[tokio::test]
async fn t2_f23_desktop_approve_paired_device_continuity_guard_aborts_on_display_protection_before_and_across_await()
 {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_dp", "dev_alice_t2_dp", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "DP Guard WS", false)
        .await;
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_t2_dp_b", "DevPass-DpB!", false)
        .await;
    let forbidden = [alice.root_passphrase.as_str()];

    // (A) Display protection degraded BEFORE approve_paired_device_inner -> 0 roster POSTs, 0 shares
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let dp = new_display_protection_manager();
        desktop.attach_display_protection(Arc::clone(&dp));
        let _ = dp.record_verification_failure("main", "window_focused", "capture lost pre-call");

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_dp_b".to_owned(),
                expected_sas_digest: sas_b.clone(),
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id.clone()],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "security_policy_violation");
        assert_eq!(h.counters.roster(), 0);
        assert_eq!(h.counters.manifest_share(), 0);
        assert_no_secret_leak(&err, &forbidden);
    }

    // (B) Display protection degraded MID-`.await` on GET /v1/devices -> 0 roster POSTs, 0 shares
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let dp = new_display_protection_manager();
        desktop.attach_display_protection(Arc::clone(&dp));
        let dp_hook = Arc::clone(&dp);
        h.arm_http_hook("GET", "/v1/devices", move || {
            let _ = dp_hook.record_verification_failure("main", "mid_await", "capture lost on GET");
        });

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_dp_b".to_owned(),
                expected_sas_digest: sas_b.clone(),
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id.clone()],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "security_policy_violation");
        assert_eq!(h.counters.roster(), 0);
        assert_eq!(h.counters.manifest_share(), 0);
        assert_no_secret_leak(&err, &forbidden);
    }

    // (C) Display protection degraded MID-`.await` on POST /v1/identity/roster -> aborts BEFORE workspace grant (0 manifest shares!)
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let dp = new_display_protection_manager();
        desktop.attach_display_protection(Arc::clone(&dp));
        let dp_hook = Arc::clone(&dp);
        h.arm_http_hook("POST", "/v1/identity/roster", move || {
            let _ =
                dp_hook.record_verification_failure("main", "mid_await", "capture lost on POST");
        });

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_dp_b".to_owned(),
                expected_sas_digest: sas_b,
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "security_policy_violation");
        assert_eq!(h.counters.manifest_share(), 0);
        assert_no_secret_leak(&err, &forbidden);
    }
}

#[tokio::test]
async fn t2_f23_desktop_approve_paired_device_continuity_guard_aborts_on_mid_await_session_switch_or_lock()
 {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_sw", "dev_alice_t2_sw", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Switch Lock WS", false)
        .await;
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_t2_sw_b", "DevPass-SwB!", false)
        .await;
    let forbidden = [alice.root_passphrase.as_str()];

    // (A) Mid-`.await` switch_workspace during GET /v1/devices -> SessionLocked, 0 roster POSTs
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let desktop_hook = Arc::clone(&desktop);
        let ws_clone = ws_id.clone();
        h.arm_http_hook("GET", "/v1/devices", move || {
            let sync_mgr = WorkspaceSyncManager::new();
            let _ = sync_mgr.switch_workspace(
                &desktop_hook,
                SwitchWorkspaceRequest {
                    target_workspace_id: Some(ws_clone),
                },
            );
        });

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_sw_b".to_owned(),
                expected_sas_digest: sas_b.clone(),
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id.clone()],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "session_locked");
        assert_eq!(h.counters.roster(), 0);
        assert_no_secret_leak(&err, &forbidden);
    }

    // (B) Mid-`.await` lock_session during GET /v1/devices -> SessionLocked, 0 roster POSTs, vault locked
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let desktop_hook = Arc::clone(&desktop);
        h.arm_http_hook("GET", "/v1/devices", move || {
            let _ = desktop_hook.lock_session();
        });

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_sw_b".to_owned(),
                expected_sas_digest: sas_b.clone(),
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id.clone()],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "session_locked");
        assert_eq!(h.counters.roster(), 0);
        assert!(!desktop.session_state().vault_unlocked);
        assert_no_secret_leak(&err, &forbidden);
    }

    // (C) Mid-`.await` lock_session during POST /v1/identity/roster -> SessionLocked, 0 manifest shares, vault locked
    {
        let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
        let desktop_hook = Arc::clone(&desktop);
        h.arm_http_hook("POST", "/v1/identity/roster", move || {
            let _ = desktop_hook.lock_session();
        });

        h.counters.reset();
        let err = approve_paired_device_inner(
            &desktop,
            ApprovePairedDeviceRequest {
                device_id: "dev_alice_t2_sw_b".to_owned(),
                expected_sas_digest: sas_b,
                root_passphrase: SecretText::new(alice.root_passphrase.clone()),
                workspace_ids_to_grant: vec![ws_id],
                caller_device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(session_id),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.ipc_code(), "session_locked");
        assert_eq!(h.counters.manifest_share(), 0);
        assert_eq!(desktop.open_document_session_count(), 0);
        assert!(!desktop.session_state().vault_unlocked);
        assert_no_secret_leak(&err, &forbidden);
    }
}

#[tokio::test]
async fn t2_f23_desktop_approve_paired_device_wrong_sas_or_non_pending_device_fails_closed() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_sas", "dev_alice_t2_sas_a", true, false)
        .await;
    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_t2_sas_b", "DevPass-SasB!", false)
        .await;
    let (_c_dir, sas_c) = h
        .pair_init_second_device(&alice, "dev_alice_t2_sas_c", "DevPass-SasC!", false)
        .await;

    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    // Approve and revoke Device C so we have a real revoked target
    let _ = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_sas_c".to_owned(),
            expected_sas_digest: sas_c,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_t2_sas_c".to_owned(),
            root_passphrase: Some(SecretText::new(alice.root_passphrase.clone())),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();

    let forbidden = [alice.root_passphrase.as_str()];
    h.counters.reset();
    h.refresh_step_up(&desktop, &alice.totp_secret).await;

    // (A1) 1-char altered SAS -> DEVICE_PAIRING_SAS_MISMATCH
    let bad_sas = format!(
        "{}{}",
        if sas_b.starts_with('A') { 'B' } else { 'A' },
        &sas_b[1..]
    );
    let e_sas = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_sas_b".to_owned(),
            expected_sas_digest: bad_sas,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_sas.ipc_code(), ERR_DEVICE_PAIRING_SAS_MISMATCH);
    assert_no_secret_leak(&e_sas, &forbidden);

    // (A2) Wrong 64-hex digest -> DEVICE_PAIRING_SAS_MISMATCH
    let e_hex = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_sas_b".to_owned(),
            expected_sas_digest: "00".repeat(32),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_hex.ipc_code(), ERR_DEVICE_PAIRING_SAS_MISMATCH);
    assert_no_secret_leak(&e_hex, &forbidden);

    // (B) Already-active device -> invalid_input
    let e_active = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: alice.device_id.clone(),
            expected_sas_digest: sas_b.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_active.ipc_code(), "invalid_input");
    assert_no_secret_leak(&e_active, &forbidden);

    // (C) Revoked device -> invalid_input
    let e_revoked = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_t2_sas_c".to_owned(),
            expected_sas_digest: sas_b.clone(),
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_revoked.ipc_code(), "invalid_input");
    assert_no_secret_leak(&e_revoked, &forbidden);

    // (D) Non-existent device -> invalid_input
    let e_missing = approve_paired_device_inner(
        &desktop,
        ApprovePairedDeviceRequest {
            device_id: "dev_does_not_exist".to_owned(),
            expected_sas_digest: sas_b,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_missing.ipc_code(), "invalid_input");
    assert_no_secret_leak(&e_missing, &forbidden);

    assert_eq!(h.counters.roster(), 0);
    assert_eq!(h.counters.manifest_share(), 0);
    let devs = list_account_devices_inner(
        &desktop,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap();
    let dev_b = devs
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_t2_sas_b")
        .unwrap();
    assert_eq!(dev_b.status, "pending_approval");
}

#[tokio::test]
async fn t2_f23_desktop_legacy_role_route_409_signed_authority_required_surfaced_verbatim() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t2_leg", "dev_alice_t2_leg", true, false)
        .await;
    let bob = h
        .create_actor("bob_t2_leg", "dev_bob_t2_leg", true, false)
        .await;
    let carol = h
        .create_actor("carol_t2_leg", "dev_carol_t2_leg", true, false)
        .await;
    let ws_id = h
        .create_signed_workspace(&alice, "Legacy Lockout WS", false)
        .await;
    h.add_member(&alice, &ws_id, &bob, "viewer").await;

    let forbidden = [alice.password.as_str(), alice.root_passphrase.as_str()];

    // (A) Live VeilApiClient::assign_workspace_role -> 409 SIGNED_AUTHORITY_REQUIRED -> DesktopError preserves code + status 409
    let store = SessionStore::new(alice.config_dir.clone());
    let sess = store.load_for_server(&h.proxy_url).unwrap();
    let mut api = VeilApiClient::new(&h.proxy_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let ks = EncryptedDeviceKeystore::load(
        &store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let reg = PurgeRegistry::new();
    let dpop = reg.register_secret(
        ks.unlock(&SecretText::new(&alice.dev_passphrase), &reg)
            .unwrap(),
    );
    api.set_dpop_signer(DeviceId::new(&alice.device_id).unwrap(), dpop.clone());
    h.advance_totp();
    let step_code = h.totp_code(&alice.totp_secret);
    let step = api
        .totp_verify(&sess.access_token, &SecretText::new(&step_code))
        .await
        .unwrap();
    let cli_err = api
        .assign_workspace_role(
            &sess.access_token,
            Some(&step.step_up_token),
            &WorkspaceId::new(&ws_id).unwrap(),
            &UserId::new(&carol.user_id).unwrap(),
            "editor",
        )
        .await
        .unwrap_err();
    dpop.purge_now();
    let desktop_err: DesktopError = cli_err.into();
    let dto = desktop_err.to_ipc_dto();
    assert_eq!(dto.code, ERR_SIGNED_AUTHORITY_REQUIRED);
    assert_eq!(dto.status, Some(409));
    assert_no_secret_leak(&desktop_err, &forbidden);

    // (B) Desktop revoke_account_device_inner without root_passphrase -> SIGNED_AUTHORITY_REQUIRED
    let (desktop, _spy, session_id) = h.build_desktop_state(&alice).await;
    h.refresh_step_up(&desktop, &alice.totp_secret).await;
    let err_rev = revoke_account_device_inner(
        &desktop,
        RevokeAccountDeviceRequest {
            device_id: alice.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_rev.ipc_code(), ERR_SIGNED_AUTHORITY_REQUIRED);
    assert_no_secret_leak(&err_rev, &forbidden);

    // (C) Control: resource-scoped share on a restricted doc in the SAME signed workspace STILL SUCCEEDS!
    let restricted_doc = create_office_document_inner(
        &desktop,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Restricted Memo".to_owned(),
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
    let shared = desktop
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: restricted_doc.resource_id,
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(shared.shared_envelopes >= 1);
}

// ============================================================================
// TIER 3 — MULTI-ACTOR / CROSS-FEATURE E2E NARRATIVES (2 tests: T3-28, T3-29)
// ============================================================================

#[tokio::test]
async fn t3_28_f23_f18_f10_desktop_approve_paired_device_six_invariants_and_grants() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t3_28", "dev_alice_28_a", true, false)
        .await;
    let strict_pq_ws = h
        .create_signed_workspace(&alice, "Strict PQ Vault", true)
        .await;
    let normal_ws = h
        .create_signed_workspace(&alice, "Normal Team WS", false)
        .await;

    let (_b_dir, sas_b) = h
        .pair_init_second_device(&alice, "dev_alice_28_classic_b", "DevPass-28B!", true)
        .await;
    let dev_c_pass = "DevPass-28C-Pq!";
    let (c_dir, sas_c) = h
        .pair_init_second_device(&alice, "dev_alice_28_pq_c", dev_c_pass, false)
        .await;

    let (desktop_a, _spy_a, session_a) = h.build_desktop_state(&alice).await;

    // Invariant 1: Wrong SAS rejected pre-unlock with 0 roster POSTs
    h.counters.reset();
    let bad_sas = format!(
        "{}{}",
        if sas_b.starts_with('A') { 'B' } else { 'A' },
        &sas_b[1..]
    );
    let e_sas = approve_paired_device_inner(
        &desktop_a,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_28_classic_b".to_owned(),
            expected_sas_digest: bad_sas,
            root_passphrase: SecretText::new("WrongBeforeUnlock".to_owned()),
            workspace_ids_to_grant: vec![strict_pq_ws.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_sas.ipc_code(), ERR_DEVICE_PAIRING_SAS_MISMATCH);
    assert_eq!(h.counters.roster(), 0);

    // Invariant 2: Approving classical Device B with strict_pq_ws activates Device B (roster_seq=2)
    // but rejects the Strict-PQ workspace grant with ERR_PQ_HYBRID_KEM_REQUIRED and 0 manifest shares!
    h.counters.reset();
    let e_pq = approve_paired_device_inner(
        &desktop_a,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_28_classic_b".to_owned(),
            expected_sas_digest: sas_b,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![strict_pq_ws.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_pq.ipc_code(), ERR_PQ_HYBRID_KEM_REQUIRED);
    assert_eq!(h.counters.roster(), 1);
    assert_eq!(h.counters.manifest_share(), 0);

    // Invariant 3: Approving PQ Device C grants BOTH strict_pq_ws & normal_ws (roster_seq=3)
    h.counters.reset();
    h.refresh_step_up(&desktop_a, &alice.totp_secret).await;
    let resp_c = approve_paired_device_inner(
        &desktop_a,
        ApprovePairedDeviceRequest {
            device_id: "dev_alice_28_pq_c".to_owned(),
            expected_sas_digest: sas_c,
            root_passphrase: SecretText::new(alice.root_passphrase.clone()),
            workspace_ids_to_grant: vec![strict_pq_ws.clone(), normal_ws.clone()],
            caller_device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap();
    assert_eq!(resp_c.roster_seq, 3);
    assert_eq!(resp_c.granted_workspace_ids.len(), 2);
    assert_eq!(h.counters.roster(), 1);
    assert_eq!(h.counters.manifest_share(), 2);

    // Invariant 4: Wrong root passphrase on subsequent operation proves RSK_u never cached
    h.counters.reset();
    let e_rsk = revoke_account_device_inner(
        &desktop_a,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_28_classic_b".to_owned(),
            root_passphrase: Some(SecretText::new("WrongRootPass-NotCached!".to_owned())),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(e_rsk, DesktopError::Crypto(_)));
    assert_eq!(h.counters.roster(), 0);

    // Invariant 5: PQ Device C logs into Desktop and passes §3.2.3 gate creating Office + Wiki
    let actor_c = Actor {
        device_id: "dev_alice_28_pq_c".to_owned(),
        config_dir: c_dir,
        dev_passphrase: dev_c_pass.to_owned(),
        ..alice.clone()
    };
    let (desktop_c, _spy_c, session_c) = h.build_desktop_state(&actor_c).await;
    let docx_c = create_office_document_inner(
        &desktop_c,
        CreateOfficeDocumentRequest {
            workspace_id: strict_pq_ws.clone(),
            folder_path: "/".to_owned(),
            title: "PQ Roadmap".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(actor_c.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_c),
        },
    )
    .await
    .unwrap();
    assert_ne!(docx_c.resource_id, "");

    let wiki_c = wiki_create_page_inner(
        &desktop_c,
        CreateWikiPageRequest {
            workspace_id: normal_ws.clone(),
            virtual_path: "/notes/device-c.md".to_owned(),
            initial_content: SecretText::new("# Created by Device C\n".to_owned()),
            cipher_suite: None,
            device_id: Some(actor_c.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_c),
        },
    )
    .await
    .unwrap();
    assert_ne!(wiki_c.resource_id, "");

    // Invariant 6: Signed-roster revoke of Device B updates status="revoked", roster_verified=false
    h.refresh_step_up(&desktop_a, &alice.totp_secret).await;
    let rev_b = revoke_account_device_inner(
        &desktop_a,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_28_classic_b".to_owned(),
            root_passphrase: Some(SecretText::new(alice.root_passphrase.clone())),
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap();
    assert_eq!(rev_b.status, "revoked");

    let listed = list_account_devices_inner(
        &desktop_a,
        ListAccountDevicesRequest {
            expected_session_id: Some(session_a),
        },
    )
    .await
    .unwrap();
    let dev_b = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_28_classic_b")
        .unwrap();
    assert_eq!(dev_b.status, "revoked");
    assert!(!dev_b.roster_verified);
    let dev_c = listed
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_28_pq_c")
        .unwrap();
    assert_eq!(dev_c.status, "active");
    assert!(dev_c.roster_verified);
}

#[tokio::test]
async fn t3_29_f21_f23_desktop_all_write_paths_gate_and_historical_vs_forged_active() {
    let h = TestHarness::start().await;
    let alice = h
        .create_actor("alice_t3_29", "dev_alice_29", true, false)
        .await;
    let dan = h.create_actor("dan_t3_29", "dev_dan_29", true, false).await;
    let bob = h.create_actor("bob_t3_29", "dev_bob_29", true, false).await;

    let ws_id = h
        .create_signed_workspace(&alice, "Multi-Actor Desktop Gate", false)
        .await;
    h.add_member(&alice, &ws_id, &dan, "admin").await;
    h.add_member(&alice, &ws_id, &bob, "editor").await;

    let (desktop_alice, spy_alice, session_alice) = h.build_desktop_state(&alice).await;
    let (desktop_bob, spy_bob, session_bob) = h.build_desktop_state(&bob).await;

    // Pin v1 baseline on both Alice and Bob
    let _ = desktop_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    let _ = desktop_bob
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();

    // 1. Bob creates Office, Wiki, Folder, and edits/saves cleanly at v1
    let _folder = create_workspace_folder_inner(
        &desktop_bob,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "docs".to_owned(),
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(session_bob),
        },
    )
    .await
    .unwrap();
    let _office = create_office_document_inner(
        &desktop_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/docs".to_owned(),
            title: "Design Doc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_bob),
        },
    )
    .await
    .unwrap();
    let wiki = wiki_create_page_inner(
        &desktop_bob,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/docs/wiki.md".to_owned(),
            initial_content: SecretText::new("# Wiki v1\n".to_owned()),
            cipher_suite: None,
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_bob),
        },
    )
    .await
    .unwrap();

    let editor_bob = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _eh = editor_bob.attach_to_desktop_state(&desktop_bob);
    let io_bob = Arc::new(EditorIoService::new());
    let _ih = io_bob.attach_to_desktop_state(&desktop_bob);
    let opened_bob = io_bob
        .open_editable_document(
            &desktop_bob,
            &editor_bob,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(session_bob),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = editor_bob
        .apply_edit(
            &desktop_bob,
            EditorApplyEditRequest {
                document_session_id: opened_bob.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Wiki v1 edited\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = io_bob
        .save_document(
            &desktop_bob,
            &editor_bob,
            EditorSaveDocumentRequest {
                document_session_id: opened_bob.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(session_bob),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: vec![],
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // 2. MITM recipient key substitution during rotate_workspace_wkek & share_document_with_user
    //    -> ERR_DEVICE_ROSTER_UNVERIFIED, 0 rotates/shares, clean storage rollback (delete == put)
    let restricted_a = create_office_document_inner(
        &desktop_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Restricted Share Target".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            restricted: true,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_alice),
        },
    )
    .await
    .unwrap();

    spy_alice.reset();
    h.counters.reset();
    let fake_x25519 = "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU=".to_owned();
    let bob_uid = bob.user_id.clone();
    h.set_mutator(move |method, path, mut body| {
        if method == "GET"
            && path.contains(&format!("/v1/users/{bob_uid}/devices/public-keys"))
            && let Some(devs) = body.get_mut("devices").and_then(Value::as_array_mut)
        {
            for d in devs {
                d["public_key_b64"] = Value::String(fake_x25519.clone());
            }
        }
        body
    });

    h.refresh_step_up(&desktop_alice, &alice.totp_secret).await;
    let e_rot_mitm = rotate_workspace_wkek_inner(
        &desktop_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_alice),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e_rot_mitm.ipc_code(), ERR_DEVICE_ROSTER_UNVERIFIED);
    assert_eq!(h.counters.rotate(), 0);
    assert_eq!(spy_alice.delete_count(), spy_alice.put_count());

    let e_share_mitm = desktop_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: restricted_a.resource_id,
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(e_share_mitm.ipc_code(), ERR_DEVICE_ROSTER_UNVERIFIED);
    assert_eq!(h.counters.share(), 0);
    h.clear_mutator();

    // 3. Dan rotates WKEK to v2, creates team-pool doc at v2, then Dan's device is revoked via signed roster
    h.advance_totp();
    let dan_t = h.totp_code(&dan.totp_secret);
    let mut dan_rot = ScriptedSecretInput::from_stdin_lines([&dan.dev_passphrase, &dan_t]);
    let rot_v2 = h
        .run_cli(
            &dan.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut dan_rot,
        )
        .await;
    let v2_manifest_blob_id = rot_v2["new_manifest_blob_id"].as_str().unwrap().to_owned();
    let (desktop_dan, _spy_dan, session_dan) = h.build_desktop_state(&dan).await;
    let v2_doc = wiki_create_page_inner(
        &desktop_dan,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/docs/v2-note.md".to_owned(),
            initial_content: SecretText::new("# Created by Dan at v2\n".to_owned()),
            cipher_suite: None,
            device_id: Some(dan.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_dan),
        },
    )
    .await
    .unwrap();
    // Refresh Bob's manifest blob id lookup path
    let listing_dan = desktop_dan
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(dan.device_id.clone()),
            passphrase: None,
        })
        .await
        .unwrap();
    let latest_v2_manifest_blob_id = listing_dan.manifest_blob_id.clone();
    assert_ne!(v2_manifest_blob_id, "");

    h.revoke_device_via_signed_roster(&dan, &dan.device_id)
        .await;

    // 4. MITM lies wkek_epoch_status="active": Bob's Office, Wiki, Folder, and Editor save ALL fail closed (0 envelopes, 0 puts)
    spy_bob.reset();
    h.counters.reset();
    h.set_mutator(|method, path, mut body| {
        if method == "POST" && path == "/v1/keys/envelopes/retrieve" {
            body["wkek_epoch_status"] = json!("active");
        }
        body
    });
    let _ = editor_bob
        .apply_edit(
            &desktop_bob,
            EditorApplyEditRequest {
                document_session_id: opened_bob.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Blocked under forged active\n".to_owned(),
                },
            },
        )
        .unwrap();

    assert_eq!(
        create_office_document_inner(
            &desktop_bob,
            CreateOfficeDocumentRequest {
                workspace_id: ws_id.clone(),
                folder_path: "/".to_owned(),
                title: "blocked_a".to_owned(),
                format: OfficeDocumentFormat::Docx,
                cipher_suite: None,
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                restricted: false,
                additional_recipient_users: vec![],
                expected_session_id: Some(session_bob),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        ERR_WKEK_COMMITMENT_INVALID
    );
    assert_eq!(
        wiki_create_page_inner(
            &desktop_bob,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: "/docs/blocked_w.md".to_owned(),
                initial_content: SecretText::new("no".to_owned()),
                cipher_suite: None,
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                restricted: false,
                additional_recipient_users: vec![],
                expected_session_id: Some(session_bob),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        ERR_WKEK_COMMITMENT_INVALID
    );
    assert_eq!(
        create_workspace_folder_inner(
            &desktop_bob,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: "blocked_f".to_owned(),
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(session_bob),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        ERR_WKEK_COMMITMENT_INVALID
    );
    assert_eq!(
        io_bob
            .save_document(
                &desktop_bob,
                &editor_bob,
                EditorSaveDocumentRequest {
                    document_session_id: opened_bob.document.document_session_id,
                    passphrase: None,
                    device_id: Some(bob.device_id.clone()),
                    expected_session_id: Some(session_bob),
                    rotate_key: true,
                    cipher_suite: None,
                    additional_recipient_users: vec![],
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err()
            .ipc_code(),
        ERR_WKEK_COMMITMENT_INVALID
    );
    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(spy_bob.put_count(), 0);
    h.clear_mutator();

    // 5. Honest stale state:
    //    (a) Forged key_chain in v2 manifest (committed with a valid Story 4 BlobFreshnessCommitment
    //        so blob freshness passes) causes Bob's Path B open_document_session to fail closed WKEK_COMMITMENT_INVALID
    let _ = &latest_v2_manifest_blob_id;
    let honest_manifest = h.commit_forged_v2_manifest_key_chain(&bob, &ws_id).await;

    let e_forged_open = desktop_bob
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: v2_doc.resource_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e_forged_open.ipc_code(), ERR_WKEK_COMMITMENT_INVALID);

    //    (b) Restore honest manifest at next revision -> Bob's Path B open_document_session SUCCEEDS while writes fail WKEK_EPOCH_STALE!
    h.restore_honest_v2_manifest_signed(&bob, &ws_id, honest_manifest)
        .await;
    let read_v2 = desktop_bob
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: v2_doc.resource_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(read_v2.plaintext_bytes > 0);
    let _ = desktop_bob.close_document_session(read_v2.document_session_id);

    spy_bob.reset();
    h.counters.reset();
    let stale_write = create_office_document_inner(
        &desktop_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "stale_blocked".to_owned(),
            format: OfficeDocumentFormat::Docx,
            cipher_suite: None,
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_bob),
        },
    )
    .await
    .unwrap_err();
    assert!(
        stale_write.ipc_code() == ERR_WKEK_COMMITMENT_INVALID
            || stale_write.ipc_code() == "WKEK_EPOCH_STALE",
        "Path A stale revoked-signer write must fail closed, got {stale_write:?}"
    );
    assert_eq!(h.counters.envelopes(), 0);
    assert_eq!(spy_bob.put_count(), 0);

    // 6. Alice rotates WKEK: unconfirmed -> WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, confirmed -> v3 active
    h.refresh_step_up(&desktop_alice, &alice.totp_secret).await;
    let e_confirm = rotate_workspace_wkek_inner(
        &desktop_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_alice),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        e_confirm.ipc_code(),
        ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED
    );

    let rot_v3 = rotate_workspace_wkek_inner(
        &desktop_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: Some(true),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(session_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot_v3.new_wk_version, 3);
    assert!(!rot_v3.wkek_stale);

    // 7. Bob resumes Office/Wiki/Editor writes at v3 and Alice decrypts them cleanly!
    let v3_wiki = wiki_create_page_inner(
        &desktop_bob,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/docs/v3-resumed.md".to_owned(),
            initial_content: SecretText::new("# Resumed at v3 cleanly!\n".to_owned()),
            cipher_suite: None,
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            restricted: false,
            additional_recipient_users: vec![],
            expected_session_id: Some(session_bob),
        },
    )
    .await
    .unwrap();

    let alice_reads_v3 = desktop_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: v3_wiki.resource_id,
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(
        alice_reads_v3.plaintext_bytes,
        u64::try_from("# Resumed at v3 cleanly!\n".len()).unwrap()
    );
    let _ = desktop_alice.close_document_session(alice_reads_v3.document_session_id);
}
