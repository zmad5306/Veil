//! End-to-end opaque-box 4-tier test suite for GitHub Story #183 (ADR-005 Story 2):
//! Desktop Rust IPC (`veil-desktop`) — Features F13, F14, F15, F16 & F21.
//!
//! # Coverage Summary (21 Tests across Tiers 1–4)
//! - **Tier 1 (7 tests — `D-T1.1`..`D-T1.7`):** Extended `WorkspaceEntriesDto`/`WorkspaceTreeDto`
//!   active & stale WKEK posture + `caller_can_rotate_wkek` across Owner/Admin vs Editor/Viewer,
//!   `list_account_devices` non-secret DTO + PQ/legacy/current/revoked badges,
//!   `revoke_account_device` sibling device returning `affected_stale_workspace_ids`,
//!   `rotate_workspace_wkek` RAM vault `DPoP` recovery (`stale -> active`), `require_pq: true`
//!   on a PQ fleet, and Admin-role rotation parity.
//! - **Tier 2 (8 tests — `D-T2.1`..`D-T2.8`):** `#[serde(deny_unknown_fields)]` rejecting inline
//!   `passphrase` & unknown fields on all 3 request DTOs + redacted `Debug`,
//!   `expected_session_id` mismatch fail-closed across all 3 commands, OS display-protection
//!   degradation before AND across `.await` on all 3 commands, `VaultLocked` & expired
//!   `TotpRequired` fail-closed (plus `list_account_devices` session-only read without vault
//!   unlock), self-revocation deterministic RAM vault/open-doc purge + `Unauthenticated` session
//!   end, verbatim `409` `IpcErrorDto.code` (`WKEK_EPOCH_STALE`, `ROTATION_ROSTER_INCOMPLETE`,
//!   `CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`) with staged manifest blob rollback & zero
//!   secret/path leakage, Editor/Viewer rotation denial, and mid-`.await` workspace switch /
//!   session lock abort.
//! - **Tier 3 (3 tests — `D-T3.1`..`D-T3.3`):** Full revoke -> browse stale -> create/save blocked
//!   (`409 WKEK_EPOCH_STALE`) -> open/read preserved -> `rotate_workspace_wkek` -> resume;
//!   over-200-device paginated roster Desktop rotation (`205` Bob PQ devices) + last-page decrypt;
//!   strict `VEIL_REQUIRE_DEVICE_POP=true` + `VEIL_REQUIRE_PQ_HYBRID_KEM=true` RAM vault
//!   lifecycle across all Story #183 commands + `lock_session` purge.
//! - **Tier 4 (3 tests — `D-T4.1`..`D-T4.3`):** Stolen second laptop recovery while Viewer
//!   continues reading; emergency self-revocation lockout & surviving-device recovery;
//!   strict-PQ desktop fleet upgrade across hybrid & legacy devices.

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
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request as AxumRequest;
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::Response as AxumResponse;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    Cli, CliClock, EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION_V3, ScriptedSecretInput,
    SecretText, SessionStore, VeilApiClient, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, UserId, WorkspaceId};
use veil_crypto::{
    ClientKeyPair, Ed25519SigningKey, HybridClientKeyPair, KdfParams, MemoryLockPolicy,
    PurgeRegistry,
};
use veil_desktop::{
    AccountDevicesDto, BrowseWorkspaceRequest, ChannelSyncEventSink, CreateOfficeDocumentRequest,
    CreateWikiPageRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DisplayProtectionConfig, DisplayProtectionEnforcement, DisplayProtectionManager,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ListAccountDevicesRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OfficeDocumentFormat, OpenDocumentSessionRequest,
    RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest, SessionLifecycleStatus,
    StorageBackendConfig, SwitchWorkspaceRequest, UnlockVaultRequest, VerifyTotpRequest,
    WorkspaceSyncManager, WorkspaceTreeDto, create_office_document_inner,
    list_account_devices_inner, revoke_account_device_inner, rotate_workspace_wkek_inner,
    wiki_create_page_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, DeviceKeyStatus,
    DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture, HardwareIsolationPosture,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore as _, SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, InMemoryBlobStore,
    NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream,
    VersionToken, WorkspaceId as StorageWsId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "story-183-desktop-e2e-bootstrap-token-32";

// ---------------------------------------------------------------------------
// Opaque-Box Storage Spy & HTTP Mid-Flight Intercept Hooks
// ---------------------------------------------------------------------------

type SyncHook = Box<dyn FnOnce() + Send>;
type AsyncHook = BoxFuture<'static, ()>;

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    put_blob_ids: Mutex<Vec<String>>,
    deleted_blob_ids: Mutex<Vec<String>>,
    on_get_blob_hook: Mutex<Option<SyncHook>>,
    on_put_blob_hook: Mutex<Option<SyncHook>>,
    on_put_blob_async_hook: Mutex<Option<AsyncHook>>,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            put_blob_ids: Mutex::new(Vec::new()),
            deleted_blob_ids: Mutex::new(Vec::new()),
            on_get_blob_hook: Mutex::new(None),
            on_put_blob_hook: Mutex::new(None),
            on_put_blob_async_hook: Mutex::new(None),
        }
    }

    fn set_on_get_blob_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_get_blob_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn set_on_put_blob_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_put_blob_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn set_on_put_blob_async_hook<Fut>(&self, fut: Fut)
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        *self.on_put_blob_async_hook.lock().unwrap() = Some(Box::pin(fut));
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn put_blobs(&self) -> Vec<String> {
        self.put_blob_ids.lock().unwrap().clone()
    }

    fn deleted_blobs(&self) -> Vec<String> {
        self.deleted_blob_ids.lock().unwrap().clone()
    }

    fn reset_counts(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.put_blob_ids.lock().unwrap().clear();
        self.deleted_blob_ids.lock().unwrap().clear();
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

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        let hook = self.on_get_blob_hook.lock().unwrap().take();
        Box::pin(async move {
            let res = self.inner.get_blob(address).await;
            if let Some(cb) = hook {
                cb();
            }
            res
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        self.put_blob_ids
            .lock()
            .unwrap()
            .push(address.blob_id.as_str().to_owned());
        let sync_hook = self.on_put_blob_hook.lock().unwrap().take();
        let async_hook = self.on_put_blob_async_hook.lock().unwrap().take();
        Box::pin(async move {
            let res = self.inner.put_blob_atomic(address, stream, condition).await;
            if let Some(cb) = sync_hook {
                cb();
            }
            if let Some(fut) = async_hook {
                fut.await;
            }
            res
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.deleted_blob_ids
            .lock()
            .unwrap()
            .push(address.blob_id.as_str().to_owned());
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

struct HttpInterceptRule {
    method: Method,
    path_prefix: String,
    callback: SyncHook,
}

type SharedHttpHook = Arc<Mutex<Option<HttpInterceptRule>>>;

async fn http_intercept_middleware(
    axum::extract::State(hook): axum::extract::State<SharedHttpHook>,
    req: AxumRequest,
    next: Next,
) -> AxumResponse {
    let maybe_cb = {
        let mut guard = hook.lock().unwrap();
        if let Some(rule) = guard.as_ref()
            && req.method() == rule.method
            && req.uri().path().starts_with(&rule.path_prefix)
        {
            guard.take().map(|r| r.callback)
        } else {
            None
        }
    };
    if let Some(cb) = maybe_cb {
        cb();
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Harness Configuration & Actors
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct HarnessConfig {
    require_device_pop: bool,
    require_pq_hybrid_kem: bool,
    enforce_stale_wkek_on_revocation: bool,
    max_devices_per_user: usize,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        Self {
            require_device_pop: true,
            require_pq_hybrid_kem: false,
            enforce_stale_wkek_on_revocation: true,
            max_devices_per_user: 64,
        }
    }
}

struct AdminActor {
    totp_secret: String,
}

struct ProvisionedUser {
    user_id: String,
    email: String,
    password: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

struct Story183DesktopHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http_hook: SharedHttpHook,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl Story183DesktopHarness {
    async fn spawn(cfg: HarnessConfig) -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::with_max_devices_per_user(
            cfg.max_devices_per_user,
        ));
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "8c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x8c; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 50;
        config.totp_rate_limit_window_secs = 180;
        config.max_devices_per_user = cfg.max_devices_per_user;
        config.require_device_pop = cfg.require_device_pop;
        config.require_pq_hybrid_kem = cfg.require_pq_hybrid_kem;
        config.enforce_stale_wkek_on_revocation = cfg.enforce_stale_wkek_on_revocation;

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            policy_store,
            Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
            audit_store,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();

        let http_hook: SharedHttpHook = Arc::new(Mutex::new(None));
        let router = build_router(state).layer(middleware::from_fn_with_state(
            Arc::clone(&http_hook),
            http_intercept_middleware,
        ));

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            server_url: format!("http://{addr}"),
            clock,
            key_vault,
            http_hook,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    fn arm_http_hook(
        &self,
        method: Method,
        path_prefix: &str,
        callback: impl FnOnce() + Send + 'static,
    ) {
        *self.http_hook.lock().unwrap() = Some(HttpInterceptRule {
            method,
            path_prefix: path_prefix.to_owned(),
            callback: Box::new(callback),
        });
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(30);
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let secret_bytes = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            None,
            "veil".to_owned(),
        );
        totp.generate(u64::try_from(self.clock.now().timestamp()).unwrap())
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--sync-root".to_owned(),
            self.sync_root.path().display().to_string(),
        ];
        argv.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::parse_from(argv);
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "CLI failed for `{}`: {e:?} (stderr: {})",
                subargs.join(" "),
                String::from_utf8_lossy(&stderr_buf)
            )
        });
        serde_json::from_slice(&stdout_buf).unwrap()
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminStory183Password!2026";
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

        AdminActor {
            totp_secret: secret,
        }
    }

    async fn assign_workspace_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        target_user_id: &str,
        role: &str,
    ) {
        let admin_cfg = self.work_dir.path().join("cfg_admin_s183");
        let admin_dev = DeviceId::new("dev_admin_s183_01").unwrap();
        let admin_pass = "AdminS183VaultPass!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in =
                ScriptedSecretInput::from_stdin_lines(["AdminStory183Password!2026", &code]);
            let _ = self
                .run_cli(
                    &admin_cfg,
                    &[
                        "login",
                        "--email",
                        "admin@veil.test",
                        "--password-stdin",
                        "--totp-stdin",
                    ],
                    &mut login_in,
                )
                .await;

            self.advance_totp_window();
            let code2 = self.generate_totp_code(&admin.totp_secret);
            let mut enroll_in = ScriptedSecretInput::from_stdin_lines([admin_pass, &code2]);
            let _ = self
                .run_cli(
                    &admin_cfg,
                    &[
                        "device",
                        "enroll",
                        "--device-id",
                        admin_dev.as_str(),
                        "--passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut enroll_in,
                )
                .await;
        }

        let store = SessionStore::new(admin_cfg);
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(ks.unlock(&SecretText::new(admin_pass), &reg).unwrap());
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

    #[allow(clippy::too_many_arguments)]
    async fn provision_user(
        &self,
        tag: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
        label: Option<&str>,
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

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let mut args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if classical_only {
            args.push("--classical-only");
        }
        if let Some(lbl) = label {
            args.push("--label");
            args.push(lbl);
        }
        let dev_json = self.run_cli(&config_dir, &args, &mut dev_in).await;
        if !classical_only {
            let ks = EncryptedDeviceKeystore::load(Path::new(
                dev_json["keystore_path"].as_str().unwrap(),
            ))
            .unwrap();
            assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);
        }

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

    async fn enroll_additional_device(
        &self,
        user: &ProvisionedUser,
        tag: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
        label: Option<&str>,
    ) -> PathBuf {
        let cfg_dir = self.work_dir.path().join(format!("cfg_{tag}"));
        fs::create_dir_all(&cfg_dir).unwrap();

        self.advance_totp_window();
        let login_code = self.generate_totp_code(&user.totp_secret);
        let mut login_in =
            ScriptedSecretInput::from_stdin_lines([user.password.clone(), login_code]);
        let _ = self
            .run_cli(
                &cfg_dir,
                &[
                    "login",
                    "--email",
                    &user.email,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut login_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&user.totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let mut args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if classical_only {
            args.push("--classical-only");
        }
        if let Some(lbl) = label {
            args.push("--label");
            args.push(lbl);
        }
        let _ = self.run_cli(&cfg_dir, &args, &mut dev_in).await;
        cfg_dir
    }

    async fn create_and_mount_workspace(
        &self,
        owner: &ProvisionedUser,
        admin: &mut AdminActor,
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
        let mount_code = self.generate_totp_code(&owner.totp_secret);
        let mut mount_in =
            ScriptedSecretInput::from_stdin_lines([mount_code, owner.passphrase.clone()]);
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

    async fn add_member_to_workspace(
        &self,
        owner: &ProvisionedUser,
        ws_id: &str,
        member: &ProvisionedUser,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&owner.totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([owner.passphrase.clone(), code]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    ws_id,
                    "--user-id",
                    &member.user_id,
                    "--role",
                    role,
                    "--device-id",
                    &owner.device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut input,
            )
            .await;
    }

    async fn add_device_to_workspace(
        &self,
        actor: &ProvisionedUser,
        ws_id: &str,
        target_user_id: Option<&str>,
        target_device_id: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&actor.totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([actor.passphrase.clone(), code]);
        let mut args = vec![
            "workspace",
            "add-device",
            "--workspace-id",
            ws_id,
            "--target-device-id",
            target_device_id,
            "--device-id",
            &actor.device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if let Some(uid) = target_user_id {
            args.push("--user-id");
            args.push(uid);
        }
        let _ = self.run_cli(&actor.config_dir, &args, &mut input).await;
    }

    async fn upload_team_doc(
        &self,
        actor: &ProvisionedUser,
        ws_id: &str,
        filename: &str,
        virtual_path: &str,
        mime_type: &str,
        content: &[u8],
    ) -> String {
        let local_path = self
            .work_dir
            .path()
            .join(format!("{}_{filename}", Uuid::new_v4()));
        fs::write(&local_path, content).unwrap();
        let local_str = local_path.display().to_string();

        self.advance_totp_window();
        let code = self.generate_totp_code(&actor.totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([actor.passphrase.clone(), code]);
        let out = self
            .run_cli(
                &actor.config_dir,
                &[
                    "encrypt",
                    "--workspace-id",
                    ws_id,
                    "--input",
                    &local_str,
                    "--virtual-path",
                    virtual_path,
                    "--mime-type",
                    mime_type,
                    "--device-id",
                    &actor.device_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut input,
            )
            .await;
        out["resource_id"].as_str().unwrap().to_owned()
    }

    async fn import_sync_root_into_store(&self, workspace_id: &str, store: &InMemoryBlobStore) {
        let storage_ws_id = StorageWsId::new(workspace_id).unwrap();
        store.mount_workspace(&storage_ws_id).await.unwrap();
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        nc.mount_workspace(&storage_ws_id).await.unwrap();
        for meta in nc.list_blobs(&storage_ws_id).await.unwrap() {
            let addr = BlobAddress::new(storage_ws_id.clone(), meta.id);
            let (bytes, _) = nc
                .get_blob(&addr)
                .await
                .unwrap()
                .into_bytes_bounded(16 * 1024 * 1024)
                .await
                .unwrap();
            store
                .put_blob_atomic(&addr, BlobStream::from_bytes(bytes), WriteCondition::Any)
                .await
                .unwrap();
        }
    }

    fn build_desktop_state<B: StorageBackend + 'static>(
        &self,
        config_dir: &Path,
        backend: Arc<B>,
        memory_lock_policy: MemoryLockPolicy,
    ) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: self.server_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: memory_lock_policy,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap()
            .with_storage_backend(backend as Arc<dyn StorageBackend>),
        )
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        user: &ProvisionedUser,
        device_id: Option<&str>,
        passphrase_override: Option<&str>,
        unlock_vault: bool,
    ) -> Uuid {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let first = state
            .login(LoginRequest {
                email: user.email.clone(),
                password: SecretText::new(user.password.clone()),
                totp_code: Some(SecretText::new(code)),
            })
            .await
            .unwrap();
        let dto = if first.status == SessionLifecycleStatus::PendingTotp {
            self.advance_totp_window();
            let c2 = self.generate_totp_code(&user.totp_secret);
            state
                .verify_totp(VerifyTotpRequest {
                    code: SecretText::new(c2),
                })
                .await
                .unwrap()
        } else {
            first
        };
        assert_eq!(dto.status, SessionLifecycleStatus::Authenticated);
        let sid = dto.session_id.unwrap();

        if unlock_vault {
            let target_dev = device_id.unwrap_or(&user.device_id).to_owned();
            let pass = passphrase_override.unwrap_or(&user.passphrase).to_owned();
            let unlocked = state
                .unlock_vault(UnlockVaultRequest {
                    passphrase: SecretText::new(pass),
                    device_id: Some(target_dev),
                })
                .await
                .unwrap();
            assert!(unlocked.vault_unlocked);
        }
        sid
    }

    async fn refresh_step_up(&self, state: &DesktopAppState, totp_secret: &str) {
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let dto = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        assert!(dto.step_up_valid);
    }

    async fn seed_pq_device_in_vault(&self, user_id: &str, device_id: &str) {
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let dpop = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        self.key_vault
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new(device_id).unwrap(),
                user_id: UserId::new(user_id).unwrap(),
                public_key_x25519: *kp.public_key().x25519.as_bytes(),
                public_key_mlkem768: Some(kp.public_key().ml_kem_768.as_bytes().to_vec()),
                public_key_ed25519: Some(*dpop.verifying_key().unwrap().as_bytes()),
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Untrusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: Some(format!("Seeded PQ {device_id}")),
                status: DeviceKeyStatus::Active,
                enrolled_at: self.clock.now(),
                revoked_at: None,
            })
            .await
            .unwrap();
    }
}

async fn browse_tree(state: &Arc<DesktopAppState>, workspace_id: &str) -> WorkspaceTreeDto {
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let (sink, _rx) = ChannelSyncEventSink::channel();
    sync_mgr
        .browse_workspace_tree(
            state,
            BrowseWorkspaceRequest {
                workspace_id: workspace_id.to_owned(),
                device_id: None,
                passphrase: None,
            },
            sink,
        )
        .await
        .unwrap()
}

fn assert_no_secret_leak(err: &DesktopError, forbidden: &[&str]) {
    let display = err.to_string();
    let ipc_json = serde_json::to_string(&err.to_ipc_dto()).unwrap();
    for needle in forbidden {
        if needle.is_empty() {
            continue;
        }
        assert!(
            !display.contains(needle),
            "error Display leaked forbidden string `{needle}`: {display}"
        );
        assert!(
            !ipc_json.contains(needle),
            "IpcErrorDto JSON leaked forbidden string `{needle}`: {ipc_json}"
        );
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

// ===========================================================================
// TIER 1 — Isolated Happy-Path Tests (D-T1.1 .. D-T1.7)
// ===========================================================================

/// D-T1.1: Extended `WorkspaceEntriesDto` and `WorkspaceTreeDto` expose active WKEK posture
/// (`wk_version == 1`, `wkek_stale == false`, `wkek_stale_reason == None`, `wkek_stale_since == None`)
/// and accurate `caller_can_rotate_wkek` (`true` for Owner & Admin, `false` for Editor & Viewer).
#[tokio::test]
async fn t1_desktop_workspace_entries_and_tree_expose_active_wkek_posture_and_role_flag() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t11_alice",
            "t11_alice@veil.test",
            "AliceT11Pass!2026",
            "dev_t11_alice",
            "AliceT11Vault!2026",
            false,
            Some("Alice Desk"),
        )
        .await;
    let dan = h
        .provision_user(
            "t11_dan",
            "t11_dan@veil.test",
            "DanT11Pass!2026",
            "dev_t11_dan",
            "DanT11Vault!2026",
            false,
            Some("Dan Desk"),
        )
        .await;
    let bob = h
        .provision_user(
            "t11_bob",
            "t11_bob@veil.test",
            "BobT11Pass!2026",
            "dev_t11_bob",
            "BobT11Vault!2026",
            false,
            Some("Bob Desk"),
        )
        .await;
    let carol = h
        .provision_user(
            "t11_carol",
            "t11_carol@veil.test",
            "CarolT11Pass!2026",
            "dev_t11_carol",
            "CarolT11Vault!2026",
            false,
            Some("Carol Desk"),
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Active Posture Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &dan, "admin")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &carol, "viewer")
        .await;
    let _ = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "Welcome.md",
            "/Welcome.md",
            "text/markdown",
            b"# Welcome\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let roles = [
        (&alice, true, "Owner Alice"),
        (&dan, true, "Admin Dan"),
        (&bob, false, "Editor Bob"),
        (&carol, false, "Viewer Carol"),
    ];

    for (actor, expected_can_rotate, label) in roles {
        let state = h.build_desktop_state(
            &actor.config_dir,
            Arc::clone(&spy),
            MemoryLockPolicy::BestEffort,
        );
        let _sid = h.login_desktop(&state, actor, None, None, true).await;

        let entries = state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: None,
            })
            .await
            .unwrap();
        assert_eq!(entries.wk_version, 1, "{label} entries wk_version");
        assert!(!entries.wkek_stale, "{label} entries wkek_stale");
        assert_eq!(entries.wkek_stale_reason, None, "{label} entries reason");
        assert_eq!(entries.wkek_stale_since, None, "{label} entries since");
        assert_eq!(
            entries.caller_can_rotate_wkek, expected_can_rotate,
            "{label} entries caller_can_rotate_wkek"
        );

        // Verify explicit JSON `null` fields match M4 TypeScript contract.
        let entries_json: Value = serde_json::to_value(&entries).unwrap();
        assert_eq!(entries_json["wk_version"], json!(1));
        assert_eq!(entries_json["wkek_stale"], json!(false));
        assert!(entries_json["wkek_stale_reason"].is_null());
        assert!(entries_json["wkek_stale_since"].is_null());
        assert_eq!(
            entries_json["caller_can_rotate_wkek"],
            json!(expected_can_rotate)
        );

        let tree = browse_tree(&state, &ws_id).await;
        assert_eq!(tree.wk_version, 1, "{label} tree wk_version");
        assert!(!tree.wkek_stale, "{label} tree wkek_stale");
        assert_eq!(tree.wkek_stale_reason, None, "{label} tree reason");
        assert_eq!(tree.wkek_stale_since, None, "{label} tree since");
        assert_eq!(
            tree.caller_can_rotate_wkek, expected_can_rotate,
            "{label} tree caller_can_rotate_wkek"
        );
    }
}

/// D-T1.2: After a member device revocation transitions the workspace to stale (`DEVICE_REVOKED`),
/// both `WorkspaceEntriesDto` and `WorkspaceTreeDto` expose `wkek_stale == true`,
/// `wkek_stale_reason == Some("DEVICE_REVOKED")`, `wkek_stale_since.is_some()`, and accurate
/// `caller_can_rotate_wkek` for Owner Alice (`true`) vs Viewer Carol (`false`).
#[tokio::test]
async fn t1_desktop_workspace_entries_and_tree_expose_stale_wkek_posture() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t12_alice",
            "t12_alice@veil.test",
            "AliceT12Pass!2026",
            "dev_t12_alice",
            "AliceT12Vault!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t12_bob",
            "t12_bob@veil.test",
            "BobT12Pass!2026",
            "dev_t12_bob_1",
            "BobT12Vault!2026",
            false,
            None,
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_additional_device(
            &bob,
            "t12_bob_2",
            "dev_t12_bob_2",
            "BobT12Vault2!2026",
            false,
            Some("Bob Tablet"),
        )
        .await;
    let carol = h
        .provision_user(
            "t12_carol",
            "t12_carol@veil.test",
            "CarolT12Pass!2026",
            "dev_t12_carol",
            "CarolT12Vault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Stale Posture Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &carol, "viewer")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Bob revokes his second device via Desktop IPC, transitioning the workspace to stale.
    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let rev = revoke_account_device_inner(
        &state_bob,
        RevokeAccountDeviceRequest {
            device_id: "dev_t12_bob_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob),
        },
    )
    .await
    .unwrap();
    assert_eq!(rev.affected_stale_workspace_ids, vec![ws_id.clone()]);

    for (actor, expected_can_rotate, label) in [(&alice, true, "Owner"), (&carol, false, "Viewer")]
    {
        let state = h.build_desktop_state(
            &actor.config_dir,
            Arc::clone(&spy),
            MemoryLockPolicy::BestEffort,
        );
        let _sid = h.login_desktop(&state, actor, None, None, true).await;

        let entries = state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: None,
            })
            .await
            .unwrap();
        assert_eq!(entries.wk_version, 1, "{label} entries wk_version");
        assert!(entries.wkek_stale, "{label} entries wkek_stale");
        assert_eq!(
            entries.wkek_stale_reason.as_deref(),
            Some("DEVICE_REVOKED"),
            "{label} entries stale reason"
        );
        assert!(
            entries.wkek_stale_since.is_some(),
            "{label} entries stale since"
        );
        assert_eq!(entries.caller_can_rotate_wkek, expected_can_rotate);

        let tree = browse_tree(&state, &ws_id).await;
        assert_eq!(tree.wk_version, 1, "{label} tree wk_version");
        assert!(tree.wkek_stale, "{label} tree wkek_stale");
        assert_eq!(tree.wkek_stale_reason.as_deref(), Some("DEVICE_REVOKED"));
        assert!(tree.wkek_stale_since.is_some());
        assert_eq!(tree.caller_can_rotate_wkek, expected_can_rotate);
    }
}

/// D-T1.3: `list_account_devices` returns strictly non-secret `AccountDevicesDto` with accurate
/// `is_post_quantum`, `status`, `is_current_device`, `label`, `enrolled_at`, and `revoked_at`,
/// and ZERO raw public/private key material in serialized JSON.
#[tokio::test]
async fn t1_desktop_list_account_devices_non_secret_fields_and_badges() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;

    // Enroll legacy classical device first (realistic legacy->PQ upgrade; avoids ADR-005 Story 1
    // anti-downgrade rejection once a DPoP-capable device exists on the account).
    let alice = h
        .provision_user(
            "t13_alice_legacy",
            "t13_alice@veil.test",
            "AliceT13Pass!2026",
            "dev_legacy",
            "AliceT13Legacy!2026",
            true,
            Some("Old Tablet"),
        )
        .await;
    let pq_pass = "AliceT13Vault!2026";
    let pq_cfg = h
        .enroll_additional_device(
            &alice,
            "t13_alice_pq",
            "dev_pq_current",
            pq_pass,
            false,
            Some("Work Laptop"),
        )
        .await;
    let _revoked_cfg = h
        .enroll_additional_device(
            &alice,
            "t13_alice_revoked",
            "dev_revoked",
            "AliceT13Revoked!2026",
            false,
            Some("Retired Phone"),
        )
        .await;

    let spy = Arc::new(SpyStorageBackend::wrap(InMemoryBlobStore::new()));
    let state_alice = h.build_desktop_state(&pq_cfg, spy, MemoryLockPolicy::BestEffort);
    let sid_alice = h
        .login_desktop(
            &state_alice,
            &alice,
            Some("dev_pq_current"),
            Some(pq_pass),
            true,
        )
        .await;

    // Revoke `dev_revoked` so all 3 states (PQ active current, Legacy active, PQ revoked) exist.
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_revoked".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    let dir: AccountDevicesDto = state_alice
        .list_account_devices(ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        })
        .await
        .unwrap();

    assert_eq!(dir.current_device_id.as_deref(), Some("dev_pq_current"));
    assert_eq!(dir.devices.len(), 3);

    let pq_cur = dir
        .devices
        .iter()
        .find(|d| d.device_id == "dev_pq_current")
        .unwrap();
    assert_eq!(pq_cur.label.as_deref(), Some("Work Laptop"));
    assert_eq!(pq_cur.algorithm, "x25519-mlkem768");
    assert!(pq_cur.is_post_quantum);
    assert_eq!(pq_cur.status, "active");
    assert!(pq_cur.is_current_device);
    assert!(pq_cur.revoked_at.is_none());

    let legacy = dir
        .devices
        .iter()
        .find(|d| d.device_id == "dev_legacy")
        .unwrap();
    assert_eq!(legacy.label.as_deref(), Some("Old Tablet"));
    assert_eq!(legacy.algorithm, "x25519");
    assert!(!legacy.is_post_quantum);
    assert_eq!(legacy.status, "active");
    assert!(!legacy.is_current_device);
    assert!(legacy.revoked_at.is_none());

    let revoked = dir
        .devices
        .iter()
        .find(|d| d.device_id == "dev_revoked")
        .unwrap();
    assert_eq!(revoked.label.as_deref(), Some("Retired Phone"));
    assert_eq!(revoked.algorithm, "x25519-mlkem768");
    assert!(revoked.is_post_quantum);
    assert_eq!(revoked.status, "revoked");
    assert!(!revoked.is_current_device);
    assert!(revoked.revoked_at.is_some());

    // Serialized JSON must NEVER include raw public/private key fields or local paths.
    let serialized = serde_json::to_string(&dir).unwrap();
    for forbidden in [
        "public_key",
        "private_key",
        "ed25519",
        "public_key_b64",
        "public_key_mlkem768_b64",
        "public_key_ed25519_b64",
        &pq_cfg.display().to_string(),
        &alice.config_dir.display().to_string(),
        pq_pass,
        &alice.passphrase,
    ] {
        assert!(
            !serialized.contains(forbidden),
            "AccountDevicesDto JSON must not expose `{forbidden}`: {serialized}"
        );
    }
}

/// D-T1.4: `revoke_account_device` on a sibling device returns sorted `affected_stale_workspace_ids`,
/// `revoked_current_device == false`, `revoked_envelopes >= 2`, and keeps the caller's Desktop
/// session `Authenticated` with `vault_unlocked == true`.
#[tokio::test]
async fn t1_desktop_revoke_account_device_sibling_returns_affected_stale_workspaces() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t14_alice",
            "t14_alice@veil.test",
            "AliceT14Pass!2026",
            "dev_t14_a1",
            "AliceT14Vault!2026",
            false,
            Some("Alice Primary"),
        )
        .await;
    let _dev2_cfg = h
        .enroll_additional_device(
            &alice,
            "t14_alice_2",
            "dev_t14_a2",
            "AliceT14Vault2!2026",
            false,
            Some("Alice Sibling"),
        )
        .await;

    let ws_1 = h
        .create_and_mount_workspace(&alice, &mut admin, "Sibling WS 1")
        .await;
    let ws_2 = h
        .create_and_mount_workspace(&alice, &mut admin, "Sibling WS 2")
        .await;

    // Wrap `dev_t14_a2` into both workspaces.
    h.add_device_to_workspace(&alice, &ws_1, None, "dev_t14_a2")
        .await;
    h.add_device_to_workspace(&alice, &ws_2, None, "dev_t14_a2")
        .await;

    let spy = Arc::new(SpyStorageBackend::wrap(InMemoryBlobStore::new()));
    let state_alice = h.build_desktop_state(&alice.config_dir, spy, MemoryLockPolicy::BestEffort);
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t14_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let resp = state_alice
        .revoke_account_device(RevokeAccountDeviceRequest {
            device_id: "dev_t14_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        })
        .await
        .unwrap();

    let mut expected_affected = vec![ws_1, ws_2];
    expected_affected.sort();

    assert_eq!(resp.device_id, "dev_t14_a2");
    assert_eq!(resp.status, "revoked");
    assert!(resp.revoked_envelopes >= 2);
    assert_eq!(resp.affected_stale_workspace_ids, expected_affected);
    assert!(!resp.revoked_current_device);

    // Local session remains active & vault unlocked because a sibling was revoked.
    let sess_after = state_alice.session_state();
    assert_eq!(sess_after.status, SessionLifecycleStatus::Authenticated);
    assert!(sess_after.vault_unlocked);
    assert_eq!(sess_after.session_id, Some(sid_alice));
}

/// D-T1.5: Under strict `VEIL_REQUIRE_DEVICE_POP=true`, `rotate_workspace_wkek` uses the RAM
/// `unlocked_vault` `DPoP` transport (zero inline passphrase) to atomically recover `stale -> active`,
/// increments `wk_version` `1 -> 2`, clears stale fields on subsequent `browse_workspace_tree`,
/// and deletes the superseded old manifest blob post-commit (`spy.deleted_blobs()`).
#[tokio::test]
async fn t1_desktop_rotate_workspace_wkek_ram_vault_dpop_recovers_stale_to_active() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: true,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t15_alice",
            "t15_alice@veil.test",
            "AliceT15Pass!2026",
            "dev_t15_alice",
            "AliceT15Vault!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t15_bob",
            "t15_bob@veil.test",
            "BobT15Pass!2026",
            "dev_t15_bob_1",
            "BobT15Vault!2026",
            false,
            None,
        )
        .await;
    let _bob_dev2 = h
        .enroll_additional_device(
            &bob,
            "t15_bob_2",
            "dev_t15_bob_2",
            "BobT15Vault2!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Recovery Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Bob revokes `dev_t15_bob_2` -> workspace becomes stale.
    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_bob,
        RevokeAccountDeviceRequest {
            device_id: "dev_t15_bob_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob),
        },
    )
    .await
    .unwrap();

    // Alice logs in and unlocks RAM vault.
    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, true)
        .await;
    let before = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert!(before.wkek_stale);
    let old_manifest_blob_id = before.manifest_blob_id.clone();

    spy.reset_counts();
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let rot = state_alice
        .rotate_workspace_wkek(RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        })
        .await
        .unwrap();

    assert_eq!(rot.workspace_id, ws_id);
    assert_eq!(rot.previous_wk_version, 1);
    assert_eq!(rot.new_wk_version, 2);
    assert_eq!(rot.wrapped_device_count, 2);
    assert_eq!(rot.recipient_user_count, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);

    // Superseded old manifest blob MUST be deleted post-commit.
    assert!(
        spy.deleted_blobs().contains(&old_manifest_blob_id),
        "old manifest blob `{old_manifest_blob_id}` should be deleted post-commit, deleted: {:?}",
        spy.deleted_blobs()
    );

    let tree_after = browse_tree(&state_alice, &ws_id).await;
    assert_eq!(tree_after.wk_version, 2);
    assert!(!tree_after.wkek_stale);
    assert_eq!(tree_after.wkek_stale_reason, None);
    assert_eq!(tree_after.wkek_stale_since, None);
}

/// D-T1.6: `rotate_workspace_wkek` with `require_pq: true` succeeds on a 100% Post-Quantum Hybrid
/// device fleet, reporting `all_pq_hybrid == true`, `new_wk_version == 2`, `wkek_stale == false`.
#[tokio::test]
async fn t1_desktop_rotate_workspace_wkek_require_pq_succeeds_on_pq_fleet() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t16_alice",
            "t16_alice@veil.test",
            "AliceT16Pass!2026",
            "dev_t16_alice",
            "AliceT16Vault!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t16_bob",
            "t16_bob@veil.test",
            "BobT16Pass!2026",
            "dev_t16_bob_1",
            "BobT16Vault!2026",
            false,
            None,
        )
        .await;
    let _bob2 = h
        .enroll_additional_device(
            &bob,
            "t16_bob_2",
            "dev_t16_bob_2",
            "BobT16Vault2!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Strict PQ Fleet Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Revoke Bob's second device so workspace is stale.
    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_bob,
        RevokeAccountDeviceRequest {
            device_id: "dev_t16_bob_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob),
        },
    )
    .await
    .unwrap();

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.previous_wk_version, 1);
    assert_eq!(rot.new_wk_version, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);
}

/// D-T1.7: Workspace Admin role sees `caller_can_rotate_wkek == true` and successfully rotates
/// WKEK on a stale workspace; Owner Alice seamlessly reads both historical v1 and newly uploaded
/// v2 documents after Admin's rotation.
#[tokio::test]
async fn t1_desktop_rotate_workspace_wkek_also_succeeds_for_admin_role() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t17_alice",
            "t17_alice@veil.test",
            "AliceT17Pass!2026",
            "dev_t17_alice_1",
            "AliceT17Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t17_alice_2",
            "dev_t17_alice_2",
            "AliceT17Vault2!2026",
            false,
            None,
        )
        .await;
    let dan = h
        .provision_user(
            "t17_dan",
            "t17_dan@veil.test",
            "DanT17Pass!2026",
            "dev_t17_dan",
            "DanT17Vault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Admin Rotation Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t17_alice_2")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &dan, "admin")
        .await;
    let v1_doc_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "History.md",
            "/History.md",
            "text/markdown",
            b"# Historical v1 content\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Alice revokes her second device -> workspace stale.
    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t17_alice_1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t17_alice_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    // Admin Dan checks tree (`caller_can_rotate_wkek == true`) and rotates WKEK.
    let state_dan = h.build_desktop_state(
        &dan.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_dan = h.login_desktop(&state_dan, &dan, None, None, true).await;
    let dan_tree = browse_tree(&state_dan, &ws_id).await;
    assert!(dan_tree.wkek_stale);
    assert!(dan_tree.caller_can_rotate_wkek);

    h.refresh_step_up(&state_dan, &dan.totp_secret).await;
    let rot = rotate_workspace_wkek_inner(
        &state_dan,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_dan),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(!rot.wkek_stale);

    // Admin Dan creates a v2 document; Owner Alice reads both v1 and v2 documents seamlessly.
    let v2_doc = wiki_create_page_inner(
        &state_dan,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PostAdminRotation.md".to_owned(),
            initial_content: SecretText::new("# Created by Admin at v2\n".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_dan),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let alice_open_v1 = state_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: v1_doc_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_open_v1.wk_version, Some(1));
    let _ = state_alice.close_document_session(alice_open_v1.document_session_id);

    let alice_open_v2 = state_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: v2_doc.resource_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_open_v2.wk_version, Some(2));
    let _ = state_alice.close_document_session(alice_open_v2.document_session_id);
}

// ===========================================================================
// TIER 2 — Boundary, Edge & Negative Tests (D-T2.1 .. D-T2.8)
// ===========================================================================

/// D-T2.1: All 3 new IPC request DTOs enforce `#[serde(deny_unknown_fields)]`, reject inline
/// `"passphrase"` and arbitrary unknown fields, deserialize valid payloads without `passphrase`,
/// and emit redacted `Debug` output with zero secret material or raw `expected_session_id`.
#[test]
fn t2_desktop_ipc_deny_unknown_fields_rejects_inline_passphrase_and_redacts_debug() {
    let sid = Uuid::new_v4();
    let sid_str = sid.to_string();

    // Reject inline `passphrase` on all 3 request DTOs.
    assert!(
        serde_json::from_str::<RotateWorkspaceWkekRequest>(
            r#"{"workspace_id":"ws_123","passphrase":"CANARY_LEAKED_PASS"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RevokeAccountDeviceRequest>(
            r#"{"device_id":"dev_123","passphrase":"CANARY_LEAKED_PASS"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ListAccountDevicesRequest>(r#"{"passphrase":"CANARY_LEAKED_PASS"}"#)
            .is_err()
    );

    // Reject arbitrary unknown fields on all 3 request DTOs.
    assert!(
        serde_json::from_str::<RotateWorkspaceWkekRequest>(
            r#"{"workspace_id":"ws_123","unexpected_field":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RevokeAccountDeviceRequest>(
            r#"{"device_id":"dev_123","unexpected_field":true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ListAccountDevicesRequest>(r#"{"unexpected_field":"nope"}"#)
            .is_err()
    );

    // Valid payloads without `passphrase` deserialize cleanly and redact sensitive identifiers in Debug.
    let rot: RotateWorkspaceWkekRequest = serde_json::from_value(json!({
        "workspace_id": "ws_valid_01",
        "require_pq": true,
        "device_id": "dev_secret_tag_01",
        "expected_session_id": sid
    }))
    .unwrap();
    let rot_dbg = format!("{rot:?}");
    assert!(rot_dbg.contains("ws_valid_01"));
    assert!(!rot_dbg.contains(&sid_str));
    assert!(!rot_dbg.contains("dev_secret_tag_01"));

    let rev: RevokeAccountDeviceRequest = serde_json::from_value(json!({
        "device_id": "dev_target_01",
        "expected_session_id": sid
    }))
    .unwrap();
    let rev_dbg = format!("{rev:?}");
    assert!(rev_dbg.contains("dev_target_01"));
    assert!(!rev_dbg.contains(&sid_str));

    let list: ListAccountDevicesRequest = serde_json::from_value(json!({
        "expected_session_id": sid
    }))
    .unwrap();
    let list_dbg = format!("{list:?}");
    assert!(!list_dbg.contains(&sid_str));
}

/// D-T2.2: Supplying a mismatched `expected_session_id` fails closed with `DesktopError::SessionLocked`
/// (`ipc_code() == "session_locked"`) across all 3 commands with zero storage puts and zero server mutations.
#[tokio::test]
async fn t2_desktop_expected_session_id_mismatch_fails_closed_across_all_three_commands() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t22_alice",
            "t22_alice@veil.test",
            "AliceT22Pass!2026",
            "dev_t22_a1",
            "AliceT22Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t22_alice_2",
            "dev_t22_a2",
            "AliceT22Vault2!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Session Guard Vault")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_real = h
        .login_desktop(&state_alice, &alice, Some("dev_t22_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let wrong_sid = Uuid::new_v4();
    assert_ne!(wrong_sid, sid_real);
    spy.reset_counts();

    let list_err = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(list_err, DesktopError::SessionLocked(_)));
    assert_eq!(list_err.ipc_code(), "session_locked");

    let revoke_err = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t22_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(revoke_err, DesktopError::SessionLocked(_)));
    assert_eq!(revoke_err.ipc_code(), "session_locked");

    let rotate_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rotate_err, DesktopError::SessionLocked(_)));
    assert_eq!(rotate_err.ipc_code(), "session_locked");

    assert_eq!(spy.put_count(), 0);

    // Confirm target device stays active and manifest stays at wk_version == 1.
    let dir = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_real),
        },
    )
    .await
    .unwrap();
    let dev2 = dir
        .devices
        .iter()
        .find(|d| d.device_id == "dev_t22_a2")
        .unwrap();
    assert_eq!(dev2.status, "active");

    let entries = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.wk_version, 1);
}

/// D-T2.3: Display-capture protection degradation BEFORE `.await` AND ACROSS `.await`
/// (via `SpyStorageBackend` for `rotate_workspace_wkek` and Axum HTTP intercept middleware on
/// `/v1/devices` & `/v1/devices/{id}/revoke` for `list_account_devices` & `revoke_account_device`)
/// fails closed with `DesktopError::SecurityPolicyViolation` (`"security_policy_violation"`),
/// zero storage commits on rotate, and zero secret/path leakage.
#[tokio::test]
async fn t2_desktop_display_protection_degraded_before_and_across_await_fails_closed() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t23_alice",
            "t23_alice@veil.test",
            "AliceT23Pass!2026",
            "dev_t23_a1",
            "AliceT23Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t23_alice_2",
            "dev_t23_a2",
            "AliceT23Vault2!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Display Protection Vault")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t23_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let cfg_str = alice.config_dir.display().to_string();
    let sync_str = h.sync_root.path().display().to_string();
    let forbidden = [
        alice.passphrase.as_str(),
        alice.password.as_str(),
        alice.totp_secret.as_str(),
        cfg_str.as_str(),
        sync_str.as_str(),
    ];

    // (a) Display protection degraded BEFORE `.await` on all 3 commands.
    let dp_before = new_display_protection_manager();
    state_alice.attach_display_protection(Arc::clone(&dp_before));
    let _ = dp_before.record_verification_failure("main", "window_focused", "capture loss before");
    spy.reset_counts();

    let e_list_before = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        e_list_before,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_list_before.ipc_code(), "security_policy_violation");
    assert_no_secret_leak(&e_list_before, &forbidden);

    let e_rev_before = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t23_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        e_rev_before,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_rev_before.ipc_code(), "security_policy_violation");
    assert_no_secret_leak(&e_rev_before, &forbidden);

    let e_rot_before = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        e_rot_before,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_rot_before.ipc_code(), "security_policy_violation");
    assert_no_secret_leak(&e_rot_before, &forbidden);
    assert_eq!(spy.put_count(), 0);

    // (b1) Across `.await` for `rotate_workspace_wkek` via SpyStorageBackend `on_get_blob`.
    let dp_rot = new_display_protection_manager();
    state_alice.attach_display_protection(Arc::clone(&dp_rot));
    let dp_rot_cb = Arc::clone(&dp_rot);
    let rot_hook_fires = Arc::new(AtomicUsize::new(0));
    let rot_hook_fires_cb = Arc::clone(&rot_hook_fires);
    spy.reset_counts();
    spy.set_on_get_blob_hook(move || {
        rot_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let _ = dp_rot_cb.record_verification_failure("main", "window_focused", "mid-rotate loss");
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let e_rot_mid = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        rot_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-rotate display-protection hook must fire"
    );
    assert!(matches!(
        e_rot_mid,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_rot_mid.ipc_code(), "security_policy_violation");
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&e_rot_mid, &forbidden);

    // (b2) Across `.await` for `list_account_devices` via Axum middleware on `GET /v1/devices`.
    let dp_list = new_display_protection_manager();
    state_alice.attach_display_protection(Arc::clone(&dp_list));
    let dp_list_cb = Arc::clone(&dp_list);
    let list_hook_fires = Arc::new(AtomicUsize::new(0));
    let list_hook_fires_cb = Arc::clone(&list_hook_fires);
    h.arm_http_hook(Method::GET, "/v1/devices", move || {
        list_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let _ = dp_list_cb.record_verification_failure("main", "window_focused", "mid-list loss");
    });
    let e_list_mid = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        list_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-list display-protection hook must fire"
    );
    assert!(matches!(
        e_list_mid,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_list_mid.ipc_code(), "security_policy_violation");
    assert_no_secret_leak(&e_list_mid, &forbidden);

    // (b3) Across `.await` for `revoke_account_device` via Axum middleware on `POST /v1/devices/`.
    let dp_rev = new_display_protection_manager();
    state_alice.attach_display_protection(Arc::clone(&dp_rev));
    let dp_rev_cb = Arc::clone(&dp_rev);
    let rev_hook_fires = Arc::new(AtomicUsize::new(0));
    let rev_hook_fires_cb = Arc::clone(&rev_hook_fires);
    h.arm_http_hook(Method::POST, "/v1/devices/dev_t23_a2/revoke", move || {
        rev_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let _ = dp_rev_cb.record_verification_failure("main", "window_focused", "mid-revoke loss");
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let e_rev_mid = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t23_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        rev_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-revoke display-protection hook must fire"
    );
    assert!(matches!(
        e_rev_mid,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(e_rev_mid.ipc_code(), "security_policy_violation");
    assert_no_secret_leak(&e_rev_mid, &forbidden);
}

/// D-T2.4: Under `VEIL_REQUIRE_DEVICE_POP=true`, (a) locked vault rejects `rotate_workspace_wkek`
/// and `revoke_account_device` with `VaultLocked` (`"vault_locked"`); (b) expired TOTP step-up
/// rejects both with `TotpRequired` (`"totp_required"`); (c) `list_account_devices` remains a
/// session-only read that succeeds without vault unlock or TOTP step-up.
#[tokio::test]
async fn t2_desktop_vault_locked_and_missing_or_expired_totp_step_up_fail_closed() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t24_alice",
            "t24_alice@veil.test",
            "AliceT24Pass!2026",
            "dev_t24_a1",
            "AliceT24Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t24_alice_2",
            "dev_t24_a2",
            "AliceT24Vault2!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Vault & StepUp Gate Vault")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    // Log in WITHOUT unlocking the RAM vault (`unlock_vault = false`).
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, false)
        .await;
    assert!(!state_alice.session_state().vault_unlocked);
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    // (c) `list_account_devices` is a session-only read and MUST succeed while vault is locked.
    let devices_while_locked = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(devices_while_locked.devices.len(), 2);

    // (a) Vault locked -> `rotate_workspace_wkek` & `revoke_account_device` fail closed with `VaultLocked`.
    spy.reset_counts();
    let rot_locked = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(rot_locked, DesktopError::VaultLocked(_)),
        "expected VaultLocked, got: {rot_locked:?}"
    );
    assert_eq!(rot_locked.ipc_code(), "vault_locked");
    assert_eq!(spy.put_count(), 0);

    let rev_locked = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t24_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(rev_locked, DesktopError::VaultLocked(_)),
        "expected VaultLocked, got: {rev_locked:?}"
    );
    assert_eq!(rev_locked.ipc_code(), "vault_locked");

    // Unlock vault, then advance clock past 300s step-up TTL -> `TotpRequired`!
    let unlocked = state_alice
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);

    h.clock.advance_secs(301);
    spy.reset_counts();

    let rot_expired = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(rot_expired, DesktopError::TotpRequired(_)),
        "expected TotpRequired, got: {rot_expired:?}"
    );
    assert_eq!(rot_expired.ipc_code(), "totp_required");
    assert_eq!(spy.put_count(), 0);

    let rev_expired = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t24_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(rev_expired, DesktopError::TotpRequired(_)),
        "expected TotpRequired, got: {rev_expired:?}"
    );
    assert_eq!(rev_expired.ipc_code(), "totp_required");

    // `list_account_devices` still works after step-up expiry (session still valid for 3600s).
    let devices_after_stepup_expiry = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    let dev2 = devices_after_stepup_expiry
        .devices
        .iter()
        .find(|d| d.device_id == "dev_t24_a2")
        .unwrap();
    assert_eq!(dev2.status, "active");
}

/// D-T2.5: Self-device revocation (`revoke_account_device` targeting the active desktop device)
/// returns `revoked_current_device == true` & `affected_stale_workspace_ids == [ws_id]`,
/// deterministically purges RAM vault + open document sessions (`open_document_session_count() == 0`,
/// `!vault_unlocked`, `PurgeRegistry` hook fired), transitions session to `Unauthenticated`,
/// and rejects all subsequent IPC calls fail-closed.
#[tokio::test]
async fn t2_desktop_self_device_revocation_deterministically_purges_vault_and_locks_session() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t25_alice",
            "t25_alice@veil.test",
            "AliceT25Pass!2026",
            "dev_t25_a1",
            "AliceT25Vault!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Self-Revoke Vault")
        .await;
    let doc_res_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "OpenMemo.md",
            "/OpenMemo.md",
            "text/markdown",
            b"# Sensitive open document in RAM\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t25_a1"), None, true)
        .await;

    // Register a PurgeRegistry hook and open a document session in RAM.
    let hook_fires = Arc::new(AtomicUsize::new(0));
    let hook_fires_clone = Arc::clone(&hook_fires);
    let _hook_id = state_alice
        .session_purge_registry()
        .register_hook(move |_| {
            hook_fires_clone.fetch_add(1, Ordering::SeqCst);
        });

    let _opened = state_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: doc_res_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(state_alice.open_document_session_count(), 1);

    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let resp = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t25_a1".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    assert!(resp.revoked_current_device);
    assert_eq!(resp.status, "revoked");
    assert_eq!(resp.affected_stale_workspace_ids, vec![ws_id.clone()]);

    // Immediate post-condition: RAM vault purged, open documents drained, session ended (`Unauthenticated`).
    let post = state_alice.session_state();
    assert_eq!(post.status, SessionLifecycleStatus::Unauthenticated);
    assert!(!post.vault_unlocked);
    assert_eq!(state_alice.open_document_session_count(), 0);
    assert!(
        hook_fires.load(Ordering::SeqCst) >= 1,
        "PurgeRegistry hook must fire on self-device revocation"
    );

    // Every subsequent IPC call MUST fail closed.
    let e_list = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        e_list,
        DesktopError::NotAuthenticated(_) | DesktopError::SessionLocked(_)
    ));

    let e_rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        e_rot,
        DesktopError::NotAuthenticated(_) | DesktopError::SessionLocked(_)
    ));

    let e_entries = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        e_entries,
        DesktopError::NotAuthenticated(_) | DesktopError::SessionLocked(_)
    ));
}

/// D-T2.6: Verbatim server `409` `IpcErrorDto.code` surfacing (`WKEK_EPOCH_STALE`,
/// `ROTATION_ROSTER_INCOMPLETE`, `CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`) with staged
/// manifest blob rollback (`spy.deleted_blobs()`) and zero secret/path leakage.
#[tokio::test]
async fn t2_desktop_server_409_codes_surfaced_verbatim_with_staged_blob_rollback_and_zero_leak() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t26_alice",
            "t26_alice@veil.test",
            "AliceT26Pass!2026",
            "dev_t26_alice",
            "AliceT26Vault!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t26_bob",
            "t26_bob@veil.test",
            "BobT26Pass!2026",
            "dev_t26_bob_1",
            "BobT26Vault!2026",
            false,
            None,
        )
        .await;
    let _bob2 = h
        .enroll_additional_device(
            &bob,
            "t26_bob_2",
            "dev_t26_bob_2",
            "BobT26Vault2!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "409 Rollback Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Bob revokes `dev_t26_bob_2` so workspace becomes stale.
    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_bob,
        RevokeAccountDeviceRequest {
            device_id: "dev_t26_bob_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob),
        },
    )
    .await
    .unwrap();

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, true)
        .await;

    let orig_manifest_blob_id = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap()
        .manifest_blob_id;

    let cfg_str = alice.config_dir.display().to_string();
    let sync_str = h.sync_root.path().display().to_string();
    let forbidden = [
        alice.passphrase.as_str(),
        alice.password.as_str(),
        alice.totp_secret.as_str(),
        cfg_str.as_str(),
        sync_str.as_str(),
        "CONFIDENTIAL_STALE_DOC_BODY",
    ];

    // (a) `WKEK_EPOCH_STALE` on both `create_office_document_inner` and `wiki_create_page_inner`.
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let office_err = create_office_document_inner(
        &state_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "BlockedOffice".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    let office_dto = office_err.to_ipc_dto();
    assert_eq!(office_dto.code, "WKEK_EPOCH_STALE");
    assert_eq!(office_dto.status, Some(409));
    assert_no_secret_leak(&office_err, &forbidden);

    let wiki_err = wiki_create_page_inner(
        &state_alice,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/BlockedWiki.md".to_owned(),
            initial_content: SecretText::new("CONFIDENTIAL_STALE_DOC_BODY".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    let wiki_dto = wiki_err.to_ipc_dto();
    assert_eq!(wiki_dto.code, "WKEK_EPOCH_STALE");
    assert_eq!(wiki_dto.status, Some(409));
    assert_no_secret_leak(&wiki_err, &forbidden);

    // (b) `ROTATION_ROSTER_INCOMPLETE`: inject a brand-new active PQ device for Bob mid-flight
    //     right after `rotate_workspace_wkek` stages the new manifest blob, BEFORE `POST /v1/keys/rotate`.
    spy.reset_counts();
    let kv_for_pq = Arc::clone(&h.key_vault);
    let bob_uid_pq = bob.user_id.clone();
    let now_pq = h.clock.now();
    let pq_race_hook_fires = Arc::new(AtomicUsize::new(0));
    let pq_race_hook_fires_cb = Arc::clone(&pq_race_hook_fires);
    spy.set_on_put_blob_async_hook(async move {
        pq_race_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        let dpop = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
        kv_for_pq
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new("dev_t26_bob_race_pq").unwrap(),
                user_id: UserId::new(&bob_uid_pq).unwrap(),
                public_key_x25519: *kp.public_key().x25519.as_bytes(),
                public_key_mlkem768: Some(kp.public_key().ml_kem_768.as_bytes().to_vec()),
                public_key_ed25519: Some(*dpop.verifying_key().unwrap().as_bytes()),
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Untrusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now_pq,
                revoked_at: None,
            })
            .await
            .unwrap();
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let roster_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        pq_race_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-rotation PQ device race hook must fire"
    );
    let roster_dto = roster_err.to_ipc_dto();
    assert_eq!(roster_dto.code, "ROTATION_ROSTER_INCOMPLETE");
    assert_eq!(roster_dto.status, Some(409));
    assert_no_secret_leak(&roster_err, &forbidden);
    assert_eq!(spy.put_count(), 1);
    assert_eq!(spy.delete_count(), 1);
    let staged_pq_blob = spy.put_blobs()[0].clone();
    assert!(spy.deleted_blobs().contains(&staged_pq_blob));
    assert!(!spy.deleted_blobs().contains(&orig_manifest_blob_id));

    // (c) `CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`: inject a classical `x25519` device for
    //     Bob mid-flight during `rotate_workspace_wkek { require_pq: true }`.
    spy.reset_counts();
    let kv_for_legacy = Arc::clone(&h.key_vault);
    let bob_uid_legacy = bob.user_id.clone();
    let now_legacy = h.clock.now();
    let legacy_race_hook_fires = Arc::new(AtomicUsize::new(0));
    let legacy_race_hook_fires_cb = Arc::clone(&legacy_race_hook_fires);
    spy.set_on_put_blob_async_hook(async move {
        legacy_race_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
        kv_for_legacy
            .register_device_key(DevicePublicKeyRecord {
                device_id: DeviceId::new("dev_t26_bob_race_legacy").unwrap(),
                user_id: UserId::new(&bob_uid_legacy).unwrap(),
                public_key_x25519: *kp.public_key().as_bytes(),
                public_key_mlkem768: None,
                public_key_ed25519: None,
                algorithm: DevicePublicKeyAlgorithm::X25519,
                trust_posture: DeviceTrustPosture::Untrusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now_legacy,
                revoked_at: None,
            })
            .await
            .unwrap();
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let pq_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        legacy_race_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-rotation legacy device race hook must fire"
    );
    let pq_dto = pq_err.to_ipc_dto();
    assert_eq!(pq_dto.code, "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION");
    assert_eq!(pq_dto.status, Some(409));
    assert_no_secret_leak(&pq_err, &forbidden);
    assert_eq!(spy.put_count(), 1);
    assert_eq!(spy.delete_count(), 1);
    let staged_legacy_blob = spy.put_blobs()[0].clone();
    assert!(spy.deleted_blobs().contains(&staged_legacy_blob));
    assert!(!spy.deleted_blobs().contains(&orig_manifest_blob_id));
}

/// D-T2.7: Editor and Viewer roles are denied `rotate_workspace_wkek` fail-closed with zero
/// storage writes (`spy.put_count() == 0`), leaving the workspace stale at `wk_version == 1`.
#[tokio::test]
async fn t2_desktop_editor_and_viewer_denied_rotate_workspace_wkek() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t27_alice",
            "t27_alice@veil.test",
            "AliceT27Pass!2026",
            "dev_t27_alice_1",
            "AliceT27Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t27_alice_2",
            "dev_t27_alice_2",
            "AliceT27Vault2!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t27_bob",
            "t27_bob@veil.test",
            "BobT27Pass!2026",
            "dev_t27_bob",
            "BobT27Vault!2026",
            false,
            None,
        )
        .await;
    let carol = h
        .provision_user(
            "t27_carol",
            "t27_carol@veil.test",
            "CarolT27Pass!2026",
            "dev_t27_carol",
            "CarolT27Vault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "RBAC Rotation Denial Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t27_alice_2")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &carol, "viewer")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Make workspace stale.
    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t27_alice_1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t27_alice_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    // Both Editor Bob and Viewer Carol attempt rotation.
    for (actor, role_label) in [(&bob, "Editor"), (&carol, "Viewer")] {
        let state = h.build_desktop_state(
            &actor.config_dir,
            Arc::clone(&spy),
            MemoryLockPolicy::BestEffort,
        );
        let sid = h.login_desktop(&state, actor, None, None, true).await;
        h.refresh_step_up(&state, &actor.totp_secret).await;
        spy.reset_counts();

        let err = rotate_workspace_wkek_inner(
            &state,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_id.clone(),
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: None,
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                DesktopError::CapabilityDenied(_) | DesktopError::Server { status: 403, .. }
            ),
            "{role_label} rotation MUST fail closed, got: {err:?}"
        );
        assert_eq!(spy.put_count(), 0, "{role_label} must NOT stage any blob");
    }

    let entries = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.wk_version, 1);
    assert!(entries.wkek_stale);
}

/// D-T2.8: Mid-`.await` workspace switch (`on_get_blob`) OR mid-`.await` `lock_session()`
/// (`on_put_blob`) during `rotate_workspace_wkek` aborts cleanly with `DesktopError::SessionLocked`,
/// leaves server manifest stale at `wk_version == 1`, and leaks zero secrets or paths.
#[tokio::test]
async fn t2_desktop_mid_await_workspace_switch_or_session_lock_aborts_rotation_cleanly() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t28_alice",
            "t28_alice@veil.test",
            "AliceT28Pass!2026",
            "dev_t28_a1",
            "AliceT28Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t28_alice_2",
            "dev_t28_a2",
            "AliceT28Vault2!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Mid-Await Interrupt Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t28_a2")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t28_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t28_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    let cfg_str = alice.config_dir.display().to_string();
    let sync_str = h.sync_root.path().display().to_string();
    let forbidden = [
        alice.passphrase.as_str(),
        alice.password.as_str(),
        alice.totp_secret.as_str(),
        cfg_str.as_str(),
        sync_str.as_str(),
    ];

    // (a) Mid-`.await` workspace switch on `get_blob`.
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let sync_cb = Arc::clone(&sync_mgr);
    let state_cb = Arc::clone(&state_alice);
    let ws_cb = ws_id.clone();
    let switch_hook_fires = Arc::new(AtomicUsize::new(0));
    let switch_hook_fires_cb = Arc::clone(&switch_hook_fires);
    spy.reset_counts();
    spy.set_on_get_blob_hook(move || {
        switch_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let _ = sync_cb.switch_workspace(
            &state_cb,
            SwitchWorkspaceRequest {
                target_workspace_id: Some(ws_cb),
            },
        );
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let switch_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        switch_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-rotation workspace-switch hook must fire"
    );
    assert!(matches!(switch_err, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&switch_err, &forbidden);

    // (b) Mid-`.await` `lock_session()` on `put_blob_atomic`.
    let state_lock_cb = Arc::clone(&state_alice);
    let lock_hook_fires = Arc::new(AtomicUsize::new(0));
    let lock_hook_fires_cb = Arc::clone(&lock_hook_fires);
    spy.reset_counts();
    spy.set_on_put_blob_hook(move || {
        lock_hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let _ = state_lock_cb.lock_session();
    });
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let lock_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        lock_hook_fires.load(Ordering::SeqCst) >= 1,
        "mid-rotation session-lock hook must fire"
    );
    assert!(matches!(lock_err, DesktopError::SessionLocked(_)));
    assert_no_secret_leak(&lock_err, &forbidden);
    assert_eq!(
        spy.put_count(),
        1,
        "mid-put_blob_atomic lock must stage exactly one blob"
    );
    assert_eq!(
        spy.delete_count(),
        1,
        "mid-put_blob_atomic lock must roll back the staged manifest blob"
    );
    assert!(
        spy.deleted_blobs().contains(&spy.put_blobs()[0]),
        "rolled-back blob must match the newly staged manifest blob"
    );
    assert_eq!(
        state_alice.session_state().status,
        SessionLifecycleStatus::Locked
    );

    // Re-login and verify server manifest was NEVER committed (still `wk_version == 1`, `stale`).
    let _sid_re = h
        .login_desktop(&state_alice, &alice, Some("dev_t28_a1"), None, true)
        .await;
    let entries = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.wk_version, 1);
    assert!(entries.wkek_stale);
}

// ===========================================================================
// TIER 3 — Cross-Feature Combination Tests (D-T3.1 .. D-T3.3)
// ===========================================================================

/// D-T3.1: Full cross-feature desktop lifecycle: `list_account_devices` -> `revoke_account_device`
/// -> `browse_workspace_tree` stale -> `create_office_document_inner` / `wiki_create_page_inner` /
/// `editor_io.save_document(rotate_key: true)` blocked (`409 WKEK_EPOCH_STALE`) ->
/// `open_document_session` & `editor_io.open_editable_document` preserved ->
/// `rotate_workspace_wkek` recovery -> all writes & rotated save resume cleanly.
#[tokio::test]
async fn t3_desktop_full_revoke_browse_stale_gate_preserved_read_rotate_resume_cycle() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t31_alice",
            "t31_alice@veil.test",
            "AliceT31Pass!2026",
            "dev_t31_a1",
            "AliceT31Vault!2026",
            false,
            Some("Alice Laptop"),
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t31_alice_2",
            "dev_t31_a2",
            "AliceT31Vault2!2026",
            false,
            Some("Alice Backup"),
        )
        .await;
    let bob = h
        .provision_user(
            "t31_bob",
            "t31_bob@veil.test",
            "BobT31Pass!2026",
            "dev_t31_bob",
            "BobT31Vault!2026",
            false,
            Some("Bob Desk"),
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Full Lifecycle Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t31_a2")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    let existing_md_res_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "Notes.md",
            "/Notes.md",
            "text/markdown",
            b"# Initial team notes v1\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t31_a1"), None, true)
        .await;

    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;

    // 1. Alice lists devices (2 active).
    let dev_list = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        dev_list
            .devices
            .iter()
            .filter(|d| d.status == "active")
            .count(),
        2
    );

    // 2. Alice revokes sibling `dev_t31_a2`.
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let rev = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t31_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rev.affected_stale_workspace_ids, vec![ws_id.clone()]);
    assert!(!rev.revoked_current_device);

    // 3. Both Alice and Bob browse tree -> stale (`DEVICE_REVOKED`), role flag differs.
    let alice_tree = browse_tree(&state_alice, &ws_id).await;
    assert!(alice_tree.wkek_stale);
    assert_eq!(
        alice_tree.wkek_stale_reason.as_deref(),
        Some("DEVICE_REVOKED")
    );
    assert!(alice_tree.caller_can_rotate_wkek);

    let bob_tree = browse_tree(&state_bob, &ws_id).await;
    assert!(bob_tree.wkek_stale);
    assert_eq!(
        bob_tree.wkek_stale_reason.as_deref(),
        Some("DEVICE_REVOKED")
    );
    assert!(!bob_tree.caller_can_rotate_wkek);

    // 4. Bob's team-pool creates fail with 409 WKEK_EPOCH_STALE.
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let office_err = create_office_document_inner(
        &state_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "StaleDoc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(office_err.to_ipc_dto().code, "WKEK_EPOCH_STALE");
    assert_eq!(office_err.to_ipc_dto().status, Some(409));

    let wiki_err = wiki_create_page_inner(
        &state_bob,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/StalePage.md".to_owned(),
            initial_content: SecretText::new("# Blocked\n".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(wiki_err.to_ipc_dto().code, "WKEK_EPOCH_STALE");
    assert_eq!(wiki_err.to_ipc_dto().status, Some(409));

    // 5. Bob's reads (`open_document_session` AND `editor_io.open_editable_document`) SUCCEED;
    //    `editor_io.save_document(rotate_key: true)` while stale fails with `409 WKEK_EPOCH_STALE`.
    let bob_open = state_bob
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: existing_md_res_id.clone(),
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = state_bob.close_document_session(bob_open.document_session_id);

    let editor_bob = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor_bob.attach_to_desktop_state(&state_bob);
    let io_bob = Arc::new(EditorIoService::new());
    let _io_hook = io_bob.attach_to_desktop_state(&state_bob);

    let opened_edit = io_bob
        .open_editable_document(
            &state_bob,
            &editor_bob,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: existing_md_res_id,
                device_id: None,
                passphrase: None,
                expected_session_id: Some(sid_bob),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let edit_doc_sid = opened_edit.document.document_session_id;
    let _ = editor_bob
        .apply_edit(
            &state_bob,
            EditorApplyEditRequest {
                document_session_id: edit_doc_sid,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Updated notes while stale\n".to_owned(),
                },
            },
        )
        .unwrap();

    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let stale_save_err = io_bob
        .save_document(
            &state_bob,
            &editor_bob,
            EditorSaveDocumentRequest {
                document_session_id: edit_doc_sid,
                passphrase: None,
                device_id: None,
                expected_session_id: Some(sid_bob),
                rotate_key: true,
                additional_recipient_users: Vec::new(),
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(stale_save_err.to_ipc_dto().code, "WKEK_EPOCH_STALE");
    assert_eq!(stale_save_err.to_ipc_dto().status, Some(409));

    // 6. Alice recovers workspace via `rotate_workspace_wkek`.
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(!rot.wkek_stale);

    // 7. `browse_workspace_tree` now shows `wkek_stale == false`, `wk_version == 2`.
    let tree_after = browse_tree(&state_bob, &ws_id).await;
    assert!(!tree_after.wkek_stale);
    assert_eq!(tree_after.wk_version, 2);

    // 8. Bob's `create_office_document_inner`, `wiki_create_page_inner`, and `editor_io.save_document`
    //    all SUCCEED now!
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let office_ok = create_office_document_inner(
        &state_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "ResumedDoc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(office_ok.virtual_path, "/ResumedDoc.docx");

    let wiki_ok = wiki_create_page_inner(
        &state_bob,
        CreateWikiPageRequest {
            workspace_id: ws_id,
            virtual_path: "/ResumedWiki.md".to_owned(),
            initial_content: SecretText::new("# Resumed after WKEK rotation\n".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(wiki_ok.virtual_path, "/ResumedWiki.md");

    let saved_ok = io_bob
        .save_document(
            &state_bob,
            &editor_bob,
            EditorSaveDocumentRequest {
                document_session_id: edit_doc_sid,
                passphrase: None,
                device_id: None,
                expected_session_id: Some(sid_bob),
                rotate_key: true,
                additional_recipient_users: Vec::new(),
                cipher_suite: None,
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(saved_ok.rotated);
    assert_eq!(saved_ok.wk_version, Some(2));
}

/// D-T3.2: Paginated >200-device member roster (`205` active Bob PQ devices spanning > `limit=100`
/// AND > `MAX_DEVICE_LIST_LIMIT=200`) during Desktop `rotate_workspace_wkek`, proving atomic commit
/// (`wrapped_device_count == 206`, `recipient_user_count == 2`) AND cryptographic WKEK v2 unwrap
/// + post-rotation document decryption on Bob's last-page device (`#205`).
#[tokio::test]
async fn t3_desktop_paginated_multi_device_member_roster_rotate_workspace_wkek() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: true,
        require_pq_hybrid_kem: true,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 256,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t32_alice",
            "t32_alice@veil.test",
            "AliceT32Pass!2026",
            "dev_t32_alice_000",
            "AliceT32Vault!2026",
            false,
            None,
        )
        .await;
    let bob = h
        .provision_user(
            "t32_bob",
            "t32_bob@veil.test",
            "BobT32Pass!2026",
            "dev_t32_bob_000",
            "BobT32Vault!2026",
            false,
            None,
        )
        .await;
    // Enroll a disposable Bob device to trigger stale transition after workspace onboarding.
    let _bob_rev_cfg = h
        .enroll_additional_device(
            &bob,
            "t32_bob_rev",
            "dev_t32_bob_rev",
            "BobT32RevVault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Paginated 205-Device Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;

    // Seed 203 intermediate active PQ devices (`dev_t32_bob_pg_001`..=`dev_t32_bob_pg_203`)
    // plus enroll Bob's 205th real v3 device (`dev_t32_bob_zz_205`) which sorts strictly LAST (>200).
    for idx in 1..=203_usize {
        h.seed_pq_device_in_vault(&bob.user_id, &format!("dev_t32_bob_pg_{idx:03}"))
            .await;
    }
    let bob_last_page_pass = "BobT32LastPageVault!2026";
    let bob_last_page_cfg = h
        .enroll_additional_device(
            &bob,
            "t32_bob_zz_205",
            "dev_t32_bob_zz_205",
            bob_last_page_pass,
            false,
            Some("Bob Last Page Device #205"),
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Bob revokes `dev_t32_bob_rev` -> workspace becomes stale; Bob now has exactly 205 active devices.
    let state_bob_pri = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob_pri = h
        .login_desktop(&state_bob_pri, &bob, Some("dev_t32_bob_000"), None, true)
        .await;
    h.refresh_step_up(&state_bob_pri, &bob.totp_secret).await;
    let rev = revoke_account_device_inner(
        &state_bob_pri,
        RevokeAccountDeviceRequest {
            device_id: "dev_t32_bob_rev".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob_pri),
        },
    )
    .await
    .unwrap();
    assert_eq!(rev.affected_stale_workspace_ids, vec![ws_id.clone()]);

    // Alice executes Desktop `rotate_workspace_wkek` across all pages -> wraps 1 + 205 = 206 devices.
    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.previous_wk_version, 1);
    assert_eq!(rot.new_wk_version, 2);
    assert_eq!(rot.wrapped_device_count, 206);
    assert_eq!(rot.recipient_user_count, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);

    // Alice creates a post-rotation v2 document.
    let post_rot_doc = wiki_create_page_inner(
        &state_alice,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/LastPageCheck.md".to_owned(),
            initial_content: SecretText::new(
                "# Decrypted by Bob device #205 on page 3!\n".to_owned(),
            ),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Boot a DesktopAppState on Bob's last-page device (`dev_t32_bob_zz_205`) and verify it
    // unwraps WKEK v2 and opens the post-rotation desktop document!
    let state_bob_205 = h.build_desktop_state(
        &bob_last_page_cfg,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let _sid_bob_205 = h
        .login_desktop(
            &state_bob_205,
            &bob,
            Some("dev_t32_bob_zz_205"),
            Some(bob_last_page_pass),
            true,
        )
        .await;

    let entries_205 = state_bob_205
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries_205.wk_version, 2);
    assert!(!entries_205.wkek_stale);

    let opened_205 = state_bob_205
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: post_rot_doc.resource_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_205.wk_version, Some(2));
    assert_eq!(opened_205.virtual_path, "/LastPageCheck.md");
    let _ = state_bob_205.close_document_session(opened_205.document_session_id);
}

/// D-T3.3: Under strict `VEIL_REQUIRE_DEVICE_POP=true` + `VEIL_REQUIRE_PQ_HYBRID_KEM=true` and
/// `MemoryLockPolicy::Required`: unlock vault ONCE and execute `list_account_devices`,
/// `revoke_account_device` (sibling), `browse_workspace_tree`, `rotate_workspace_wkek`,
/// `refresh_session`, and `create_office_document_inner` with ZERO extra passphrase prompts;
/// then `lock_session()` purges RAM secrets (`purged_secret_targets >= 1`, `!vault_unlocked`)
/// and subsequent `rotate_workspace_wkek` fails closed with `SessionLocked`.
#[tokio::test]
async fn t3_desktop_strict_dpop_ram_vault_lifecycle_across_all_story_183_commands() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: true,
        require_pq_hybrid_kem: true,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t33_alice",
            "t33_alice@veil.test",
            "AliceT33Pass!2026",
            "dev_t33_a1",
            "AliceT33Vault!2026",
            false,
            Some("Alice Strict Primary"),
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t33_alice_2",
            "dev_t33_a2",
            "AliceT33Vault2!2026",
            false,
            Some("Alice Strict Sibling"),
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Strict DPoP RAM Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t33_a2")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::Required,
    );
    // Log in and unlock vault ONCE (zero extra passphrases from here on).
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t33_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    // 1. `list_account_devices`
    let list_dto = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(list_dto.devices.len(), 2);

    // 2. `revoke_account_device` (sibling)
    let rev = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t33_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert!(!rev.revoked_current_device);
    assert_eq!(rev.affected_stale_workspace_ids, vec![ws_id.clone()]);

    // 3. `browse_workspace_tree` (zero passphrase)
    let tree = browse_tree(&state_alice, &ws_id).await;
    assert!(tree.wkek_stale);

    // 4. `rotate_workspace_wkek` (RAM vault DPoP)
    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);

    // 5. `refresh_session` (reusing RAM DPoP without re-prompting passphrase!)
    let refreshed = state_alice.refresh_session().await.unwrap();
    assert_eq!(refreshed.status, SessionLifecycleStatus::Authenticated);
    assert!(refreshed.vault_unlocked);

    // 6. `create_office_document_inner` (reusing RAM vault without passphrase)
    let created = create_office_document_inner(
        &state_alice,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "StrictDpopReport".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(created.virtual_path, "/StrictDpopReport.docx");

    // 6b. Open the newly created v2 document via RAM vault (zero passphrase), then verify
    //     `lock_session()` purges both open document sessions and RAM vault secrets.
    let hook_fires = Arc::new(AtomicUsize::new(0));
    let hook_fires_clone = Arc::clone(&hook_fires);
    let _hook_id = state_alice
        .session_purge_registry()
        .register_hook(move |_| {
            hook_fires_clone.fetch_add(1, Ordering::SeqCst);
        });
    let opened = state_alice
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: created.resource_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened.wk_version, Some(2));
    assert_eq!(state_alice.open_document_session_count(), 1);

    // 7. `lock_session()` purges RAM secrets and blocks subsequent `rotate_workspace_wkek`.
    let locked = state_alice.lock_session();
    assert_eq!(locked.status, SessionLifecycleStatus::Locked);
    assert_eq!(locked.purged_document_sessions, 1);
    assert!(locked.purged_secret_targets >= 1);
    assert!(hook_fires.load(Ordering::SeqCst) >= 1);
    assert_eq!(state_alice.open_document_session_count(), 0);
    assert!(!state_alice.session_state().vault_unlocked);

    let post_lock_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id,
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(post_lock_err, DesktopError::SessionLocked(_)));
}

// ===========================================================================
// TIER 4 — Real-World Multi-Actor Desktop Scenarios (D-T4.1 .. D-T4.3)
// ===========================================================================

/// D-T4.1: **Stolen Second Laptop Recovery:** Owner Alice (`dev_alice_desk` + stolen
/// `dev_alice_laptop`), Editor Bob, and Viewer Carol share a workspace with existing files.
/// Alice identifies & revokes `dev_alice_laptop` -> stolen laptop immediately rejected ->
/// Viewer Carol continues reading existing doc while Editor Bob's create is blocked with
/// `WKEK_EPOCH_STALE` -> Alice refreshes keys (`rotate_workspace_wkek`) -> Bob creates a new
/// `.docx` -> Carol refreshes tree (`wkek_stale == false`) and reads both pre-revocation and
/// post-rotation documents.
#[tokio::test]
async fn t4_desktop_owner_revokes_stolen_laptop_and_refreshes_keys_while_viewer_reads() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t41_alice_desk",
            "t41_alice@veil.test",
            "AliceT41Pass!2026",
            "dev_alice_desk",
            "AliceT41DeskVault!2026",
            false,
            Some("Alice Office Desktop"),
        )
        .await;
    let laptop_pass = "AliceT41LaptopVault!2026";
    let alice_laptop_cfg = h
        .enroll_additional_device(
            &alice,
            "t41_alice_laptop",
            "dev_alice_laptop",
            laptop_pass,
            false,
            Some("Alice Travel Laptop"),
        )
        .await;
    let bob = h
        .provision_user(
            "t41_bob",
            "t41_bob@veil.test",
            "BobT41Pass!2026",
            "dev_bob_desk",
            "BobT41Vault!2026",
            false,
            None,
        )
        .await;
    let carol = h
        .provision_user(
            "t41_carol",
            "t41_carol@veil.test",
            "CarolT41Pass!2026",
            "dev_carol_desk",
            "CarolT41Vault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Executive Strategy Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_alice_laptop")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &carol, "viewer")
        .await;
    let pre_rev_doc_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "BoardBrief.md",
            "/BoardBrief.md",
            "text/markdown",
            b"# Q4 Board Brief (v1)\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // All 4 Desktop instances are active concurrently.
    let state_alice_desk = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice_desk = h
        .login_desktop(
            &state_alice_desk,
            &alice,
            Some("dev_alice_desk"),
            None,
            true,
        )
        .await;

    let state_alice_laptop = h.build_desktop_state(
        &alice_laptop_cfg,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let _sid_alice_laptop = h
        .login_desktop(
            &state_alice_laptop,
            &alice,
            Some("dev_alice_laptop"),
            Some(laptop_pass),
            true,
        )
        .await;

    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;

    let state_carol = h.build_desktop_state(
        &carol.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let _sid_carol = h
        .login_desktop(&state_carol, &carol, None, None, true)
        .await;

    // Alice inspects her devices on `dev_alice_desk` and revokes the stolen `dev_alice_laptop`.
    let alice_devices = list_account_devices_inner(
        &state_alice_desk,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice_desk),
        },
    )
    .await
    .unwrap();
    let stolen_summary = alice_devices
        .devices
        .iter()
        .find(|d| d.device_id == "dev_alice_laptop")
        .unwrap();
    assert!(!stolen_summary.is_current_device);
    assert_eq!(stolen_summary.status, "active");

    h.refresh_step_up(&state_alice_desk, &alice.totp_secret)
        .await;
    let rev = revoke_account_device_inner(
        &state_alice_desk,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_laptop".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice_desk),
        },
    )
    .await
    .unwrap();
    assert!(!rev.revoked_current_device);
    assert_eq!(rev.affected_stale_workspace_ids, vec![ws_id.clone()]);

    // Stolen laptop's active session is immediately rejected on any server call!
    let stolen_err = state_alice_laptop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            stolen_err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            } | DesktopError::NotAuthenticated(_)
        ),
        "stolen laptop must be rejected immediately, got: {stolen_err:?}"
    );

    // Viewer Carol sees stale posture (`caller_can_rotate_wkek == false`) yet STILL reads existing doc.
    let carol_tree_stale = browse_tree(&state_carol, &ws_id).await;
    assert!(carol_tree_stale.wkek_stale);
    assert!(!carol_tree_stale.caller_can_rotate_wkek);

    let carol_open_stale = state_carol
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: pre_rev_doc_id.clone(),
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = state_carol.close_document_session(carol_open_stale.document_session_id);

    // Editor Bob's attempt to create a new Office document while stale fails with `WKEK_EPOCH_STALE`.
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let bob_blocked = create_office_document_inner(
        &state_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "BlockedUpdate".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bob_blocked.to_ipc_dto().code, "WKEK_EPOCH_STALE");

    // Owner Alice sees `caller_can_rotate_wkek == true` and refreshes workspace keys.
    let alice_tree = browse_tree(&state_alice_desk, &ws_id).await;
    assert!(alice_tree.wkek_stale);
    assert!(alice_tree.caller_can_rotate_wkek);

    h.refresh_step_up(&state_alice_desk, &alice.totp_secret)
        .await;
    let rot = rotate_workspace_wkek_inner(
        &state_alice_desk,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice_desk),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(!rot.wkek_stale);

    // Bob now creates a new `.docx` document under WKEK v2.
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;
    let bob_new_doc = create_office_document_inner(
        &state_bob,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "PostRecoveryPlan".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_new_doc.virtual_path, "/PostRecoveryPlan.docx");

    // Viewer Carol refreshes tree (`wkek_stale == false`) and opens BOTH v1 & v2 documents!
    let carol_tree_after = browse_tree(&state_carol, &ws_id).await;
    assert!(!carol_tree_after.wkek_stale);
    assert_eq!(carol_tree_after.wk_version, 2);

    let carol_v1 = state_carol
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: pre_rev_doc_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(carol_v1.wk_version, Some(1));
    let _ = state_carol.close_document_session(carol_v1.document_session_id);

    let carol_v2 = state_carol
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: bob_new_doc.resource_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(carol_v2.wk_version, Some(2));
    let _ = state_carol.close_document_session(carol_v2.document_session_id);
}

/// D-T4.2: **Emergency Self-Revocation & Surviving Device Recovery:** Alice triggers self-revocation
/// on `dev_alice_compromised` while holding an open document session -> compromised desktop purges
/// RAM vault + open document sessions + ends session (`Unauthenticated`) -> Alice boots her
/// surviving `dev_alice_backup` Desktop, observes `wkek_stale == true`, rotates WKEK -> recovers
/// workspace to `wk_version == 2, wkek_stale == false` -> Alice & Editor Bob resume creating docs
/// while `dev_alice_compromised` stays permanently locked out.
#[tokio::test]
async fn t4_desktop_self_revocation_emergency_lockout_and_surviving_device_recovery() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t42_alice_comp",
            "t42_alice@veil.test",
            "AliceT42Pass!2026",
            "dev_alice_compromised",
            "AliceT42CompVault!2026",
            false,
            Some("Compromised Laptop"),
        )
        .await;
    let backup_pass = "AliceT42BackupVault!2026";
    let alice_backup_cfg = h
        .enroll_additional_device(
            &alice,
            "t42_alice_backup",
            "dev_alice_backup",
            backup_pass,
            false,
            Some("Surviving Backup Desk"),
        )
        .await;
    let bob = h
        .provision_user(
            "t42_bob",
            "t42_bob@veil.test",
            "BobT42Pass!2026",
            "dev_t42_bob",
            "BobT42Vault!2026",
            false,
            None,
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Emergency Recovery Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_alice_backup")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    let doc_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "Runbook.md",
            "/Runbook.md",
            "text/markdown",
            b"# Incident Runbook\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Compromised desktop has an active document session open in RAM.
    let state_comp = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_comp = h
        .login_desktop(
            &state_comp,
            &alice,
            Some("dev_alice_compromised"),
            None,
            true,
        )
        .await;
    let _open_doc = state_comp
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: doc_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(state_comp.open_document_session_count(), 1);

    // Emergency self-revocation on `dev_alice_compromised`.
    h.refresh_step_up(&state_comp, &alice.totp_secret).await;
    let self_rev = revoke_account_device_inner(
        &state_comp,
        RevokeAccountDeviceRequest {
            device_id: "dev_alice_compromised".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_comp),
        },
    )
    .await
    .unwrap();
    assert!(self_rev.revoked_current_device);
    assert_eq!(self_rev.affected_stale_workspace_ids, vec![ws_id.clone()]);
    assert_eq!(
        state_comp.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
    assert!(!state_comp.session_state().vault_unlocked);
    assert_eq!(state_comp.open_document_session_count(), 0);

    // Alice boots surviving `dev_alice_backup`, sees `wkek_stale == true`, and rotates WKEK.
    let state_backup = h.build_desktop_state(
        &alice_backup_cfg,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_backup = h
        .login_desktop(
            &state_backup,
            &alice,
            Some("dev_alice_backup"),
            Some(backup_pass),
            true,
        )
        .await;

    let backup_tree = browse_tree(&state_backup, &ws_id).await;
    assert!(backup_tree.wkek_stale);
    assert!(backup_tree.caller_can_rotate_wkek);

    h.refresh_step_up(&state_backup, &alice.totp_secret).await;
    let rot = rotate_workspace_wkek_inner(
        &state_backup,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_backup),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(!rot.wkek_stale);

    // Both Alice (backup) and Bob resume creating shared documents!
    let state_bob = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_bob = h.login_desktop(&state_bob, &bob, None, None, true).await;
    h.refresh_step_up(&state_bob, &bob.totp_secret).await;

    let bob_doc = wiki_create_page_inner(
        &state_bob,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/AfterSelfRevoke.md".to_owned(),
            initial_content: SecretText::new("# Team back online at v2\n".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let alice_reads_bob = state_backup
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: bob_doc.resource_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_reads_bob.wk_version, Some(2));
    let _ = state_backup.close_document_session(alice_reads_bob.document_session_id);

    // Compromised device attempting fresh login + workspace access stays permanently locked out.
    let _sid_comp_retry = h
        .login_desktop(
            &state_comp,
            &alice,
            Some("dev_alice_compromised"),
            None,
            true,
        )
        .await;
    let comp_err = state_comp
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: Some("dev_alice_compromised".to_owned()),
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            comp_err,
            DesktopError::Server {
                status: 401 | 403 | 404,
                ..
            } | DesktopError::CapabilityDenied(_)
                | DesktopError::NotAuthenticated(_)
        ),
        "revoked compromised device must stay permanently locked out, got: {comp_err:?}"
    );
}

/// D-T4.3: **Strict-PQ Desktop Fleet Upgrade:** Mixed fleet (`require_pq_hybrid_kem = false,
/// require_device_pop = false, enforce_stale_wkek_on_revocation = true`): Owner Alice (PQ v3)
/// + Editor Bob (legacy classical `x25519` v1 + newly enrolled PQ v3) share a workspace.
/// Alice attempts `rotate_workspace_wkek { require_pq: true }` -> fails closed with
/// `409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`. Bob inspects `list_account_devices`
/// (`is_post_quantum: false` vs `true`), revokes his legacy device -> workspace transitions to
/// `stale` (`DEVICE_REVOKED`). Alice refreshes tree, runs `rotate_workspace_wkek { require_pq: true }`
/// -> succeeds (`all_pq_hybrid: true, new_wk_version: 2, wkek_stale: false`). Bob's PQ desktop
/// reads the historical v1 doc and creates a new v2 doc; legacy device stays permanently locked out.
#[tokio::test]
async fn t4_desktop_strict_pq_migration_across_hybrid_and_legacy_desktop_devices() {
    let h = Story183DesktopHarness::spawn(HarnessConfig {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t43_alice",
            "t43_alice@veil.test",
            "AliceT43Pass!2026",
            "dev_t43_alice_pq",
            "AliceT43Vault!2026",
            false,
            Some("Alice PQ"),
        )
        .await;
    let bob = h
        .provision_user(
            "t43_bob_legacy",
            "t43_bob@veil.test",
            "BobT43Pass!2026",
            "dev_t43_bob_legacy",
            "BobT43LegacyVault!2026",
            true,
            Some("Bob Legacy Classical"),
        )
        .await;
    let bob_pq_pass = "BobT43PqVault!2026";
    let bob_pq_cfg = h
        .enroll_additional_device(
            &bob,
            "t43_bob_pq",
            "dev_t43_bob_pq",
            bob_pq_pass,
            false,
            Some("Bob PQ Hybrid Laptop"),
        )
        .await;

    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Strict PQ Migration Vault")
        .await;
    h.add_member_to_workspace(&alice, &ws_id, &bob, "editor")
        .await;
    let v1_doc_id = h
        .upload_team_doc(
            &alice,
            &ws_id,
            "LegacyEraDoc.md",
            "/LegacyEraDoc.md",
            "text/markdown",
            b"# Created during mixed fleet era (v1)\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Alice attempts strict-PQ rotation -> blocked fail-closed by Bob's active classical device.
    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, None, None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;

    let blocked_pq = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        blocked_pq.to_ipc_dto().code,
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    assert_eq!(blocked_pq.to_ipc_dto().status, Some(409));

    // Bob logs in on his new PQ laptop, inspects devices (`is_post_quantum: false` vs `true`),
    // and revokes his legacy classical device.
    let state_bob_pq =
        h.build_desktop_state(&bob_pq_cfg, Arc::clone(&spy), MemoryLockPolicy::BestEffort);
    let sid_bob_pq = h
        .login_desktop(
            &state_bob_pq,
            &bob,
            Some("dev_t43_bob_pq"),
            Some(bob_pq_pass),
            true,
        )
        .await;

    let bob_devices = list_account_devices_inner(
        &state_bob_pq,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_bob_pq),
        },
    )
    .await
    .unwrap();
    let legacy_row = bob_devices
        .devices
        .iter()
        .find(|d| d.device_id == "dev_t43_bob_legacy")
        .unwrap();
    let pq_row = bob_devices
        .devices
        .iter()
        .find(|d| d.device_id == "dev_t43_bob_pq")
        .unwrap();
    assert!(!legacy_row.is_post_quantum);
    assert!(pq_row.is_post_quantum);
    assert!(pq_row.is_current_device);

    h.refresh_step_up(&state_bob_pq, &bob.totp_secret).await;
    let rev_legacy = revoke_account_device_inner(
        &state_bob_pq,
        RevokeAccountDeviceRequest {
            device_id: "dev_t43_bob_legacy".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_bob_pq),
        },
    )
    .await
    .unwrap();
    assert!(!rev_legacy.revoked_current_device);
    assert_eq!(rev_legacy.affected_stale_workspace_ids, vec![ws_id.clone()]);

    // Alice refreshes tree (`wkek_stale == true`, `DEVICE_REVOKED`) and runs strict-PQ rotation.
    let alice_tree = browse_tree(&state_alice, &ws_id).await;
    assert!(alice_tree.wkek_stale);
    assert_eq!(
        alice_tree.wkek_stale_reason.as_deref(),
        Some("DEVICE_REVOKED")
    );

    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.new_wk_version, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);

    // Bob's PQ laptop reads the historical v1 document AND creates a new v2 document!
    let bob_reads_v1 = state_bob_pq
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: v1_doc_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(bob_reads_v1.wk_version, Some(1));
    let _ = state_bob_pq.close_document_session(bob_reads_v1.document_session_id);

    h.refresh_step_up(&state_bob_pq, &bob.totp_secret).await;
    let bob_creates_v2 = wiki_create_page_inner(
        &state_bob_pq,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/StrictPqEraDoc.md".to_owned(),
            initial_content: SecretText::new("# Pure Post-Quantum v2 document\n".to_owned()),
            passphrase: None,
            device_id: None,
            expected_session_id: Some(sid_bob_pq),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_creates_v2.virtual_path, "/StrictPqEraDoc.md");

    // Legacy classical device is permanently locked out from the workspace!
    let state_bob_legacy = h.build_desktop_state(
        &bob.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let _sid_legacy = h
        .login_desktop(
            &state_bob_legacy,
            &bob,
            Some("dev_t43_bob_legacy"),
            None,
            true,
        )
        .await;
    let legacy_err = state_bob_legacy
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: Some("dev_t43_bob_legacy".to_owned()),
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            legacy_err,
            DesktopError::Server {
                status: 401 | 403 | 404,
                ..
            } | DesktopError::CapabilityDenied(_)
        ),
        "revoked legacy device must be permanently locked out, got: {legacy_err:?}"
    );
}

// ===========================================================================
// TIER 5 — Adversarial Rollback & Concurrency Hardening
// ===========================================================================

/// T5.1: Concurrent manifest blob `VersionToken` change right before `POST /v1/keys/rotate`
/// triggers `list_blobs` conflict detection, rolls back the newly staged manifest blob without
/// touching the original manifest blob, returns `DesktopError::Conflict` (`storage_conflict`),
/// leaks zero secrets/paths, and leaves the server manifest untouched at `wk_version == 1` (`stale`).
#[tokio::test]
async fn t5_desktop_rotate_wkek_concurrent_manifest_version_change_rolls_back_staged_blob() {
    let h = Story183DesktopHarness::spawn(HarnessConfig::default()).await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "t51_alice",
            "t51_alice@veil.test",
            "AliceT51Pass!2026",
            "dev_t51_a1",
            "AliceT51Vault!2026",
            false,
            None,
        )
        .await;
    let _alice2 = h
        .enroll_additional_device(
            &alice,
            "t51_alice_2",
            "dev_t51_a2",
            "AliceT51Vault2!2026",
            false,
            None,
        )
        .await;
    let ws_id = h
        .create_and_mount_workspace(&alice, &mut admin, "Concurrent Manifest Version Vault")
        .await;
    h.add_device_to_workspace(&alice, &ws_id, None, "dev_t51_a2")
        .await;

    let mem_store = InMemoryBlobStore::new();
    h.import_sync_root_into_store(&ws_id, &mem_store).await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    let state_alice = h.build_desktop_state(
        &alice.config_dir,
        Arc::clone(&spy),
        MemoryLockPolicy::BestEffort,
    );
    let sid_alice = h
        .login_desktop(&state_alice, &alice, Some("dev_t51_a1"), None, true)
        .await;
    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let _ = revoke_account_device_inner(
        &state_alice,
        RevokeAccountDeviceRequest {
            device_id: "dev_t51_a2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();

    // Locate the original v1 manifest blob and snapshot its bytes before rotation.
    let storage_ws_id = StorageWsId::new(&ws_id).unwrap();
    let initial_blobs = spy.inner.list_blobs(&storage_ws_id).await.unwrap();
    assert_eq!(
        initial_blobs.len(),
        1,
        "workspace should initially contain only the v1 manifest blob"
    );
    let orig_manifest_meta = initial_blobs[0].clone();
    let orig_manifest_blob_id = orig_manifest_meta.id.as_str().to_owned();
    let orig_manifest_addr = BlobAddress::new(storage_ws_id, orig_manifest_meta.id.clone());
    let orig_manifest_bytes = spy
        .inner
        .get_blob(&orig_manifest_addr)
        .await
        .unwrap()
        .stream
        .collect_all()
        .await
        .unwrap();

    let cfg_str = alice.config_dir.display().to_string();
    let sync_str = h.sync_root.path().display().to_string();
    let forbidden = [
        alice.passphrase.as_str(),
        alice.password.as_str(),
        alice.totp_secret.as_str(),
        cfg_str.as_str(),
        sync_str.as_str(),
    ];

    // Mutate the original manifest blob's VersionToken on the underlying store while the new
    // manifest blob is staged, right before `rotate_workspace_wkek_inner`'s `list_blobs` check.
    let hook_fires = Arc::new(AtomicUsize::new(0));
    let hook_fires_cb = Arc::clone(&hook_fires);
    let spy_cb = Arc::clone(&spy);
    let orig_addr_cb = orig_manifest_addr.clone();
    let orig_bytes_cb = orig_manifest_bytes.clone();
    spy.reset_counts();
    spy.set_on_put_blob_async_hook(async move {
        hook_fires_cb.fetch_add(1, Ordering::SeqCst);
        let updated_meta = spy_cb
            .inner
            .put_blob_atomic(
                &orig_addr_cb,
                BlobStream::from_bytes(orig_bytes_cb),
                WriteCondition::Any,
            )
            .await
            .unwrap();
        assert_ne!(
            updated_meta.version, orig_manifest_meta.version,
            "concurrent overwrite must advance the original manifest VersionToken"
        );
    });

    h.refresh_step_up(&state_alice, &alice.totp_secret).await;
    let err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();

    assert!(
        hook_fires.load(Ordering::SeqCst) >= 1,
        "concurrent VersionToken mutation hook must fire during put_blob_atomic"
    );
    assert!(
        matches!(err, DesktopError::Conflict(_)),
        "concurrent manifest VersionToken change must return DesktopError::Conflict, got: {err:?}"
    );
    assert_eq!(err.ipc_code(), "storage_conflict");
    assert_no_secret_leak(&err, &forbidden);
    assert_eq!(
        spy.put_count(),
        1,
        "rotation must stage exactly one new manifest blob"
    );
    assert_eq!(
        spy.delete_count(),
        1,
        "conflict must delete the newly staged manifest blob"
    );
    let staged_blob_id = spy.put_blobs()[0].clone();
    assert!(
        spy.deleted_blobs().contains(&staged_blob_id),
        "staged manifest blob must be rolled back on VersionToken conflict"
    );
    assert!(
        !spy.deleted_blobs().contains(&orig_manifest_blob_id),
        "original manifest blob must NOT be deleted on VersionToken conflict"
    );

    // Server manifest must remain untouched at wk_version == 1 and wkek_stale == true.
    let entries = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.wk_version, 1);
    assert!(entries.wkek_stale);
}
