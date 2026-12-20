//! End-to-End Desktop Rust Integration Tests for Story #194: Zero-Knowledge Advisory Edit Leases
//! (`acquire_document_edit_lease`, `release_document_edit_lease`, `list_workspace_edit_leases`,
//! open integration, genuine `read_only` & `skip_edit_lease` postures, ~45s renewal heartbeat,
//! and all teardown paths against a live Keystore v3 DPoP-enforced `veil-server`).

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
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION_V3,
    ScriptedSecretInput, SecretText, SessionStore, VeilApiClient, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{KdfParams, MemoryLockPolicy, PurgeRegistry};
use veil_desktop::{
    AcquireDocumentEditLeaseRequest, CreateOfficeDocumentRequest, CreateWikiPageRequest,
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DisplayProtectionConfig,
    DisplayProtectionEnforcement, DisplayProtectionManager, DraftEditorKind,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ForceOverwriteDocumentSessionRequest,
    ListWorkspaceEditLeasesRequest, LoginRequest, LokBridgeConfig, LokBridgeManager,
    LokDocumentSessionRefRequest, LokOpenDocumentRequest, LokPostKeyRequest, LokPostMouseRequest,
    LokPostUnoCommandRequest, LokRenderTileRequest, LokSelectTextRequest, LokSetCellFormulaRequest,
    LokWorkerLaunchMode, NoopLokEventSink, OfficeDocumentFormat, OpenDocumentSessionRequest,
    ReleaseDocumentEditLeaseRequest, ReloadDocumentSessionRequest, RevokeAccountDeviceRequest,
    SaveDocumentAsCopyRequest, SaveDocumentDraftRequest, SessionLifecycleStatus,
    StorageBackendConfig, UnlockVaultRequest, VerifyTotpRequest, acquire_document_edit_lease_inner,
    create_office_document_inner, force_overwrite_document_session_inner,
    handle_display_protection_loss, list_workspace_edit_leases_inner,
    lock_session_with_bounded_draft_flush, release_document_edit_lease_inner,
    reload_document_session_inner, revoke_account_device_inner, save_document_as_copy_inner,
    save_document_draft_inner, wiki_create_page_inner,
};
use veil_lok_worker::{LokKeyEventType, LokMouseEventType, LokTextSelectionType};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureProtector,
};
use veil_server::{
    AccountStatus, AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, IdentityStore as _,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "story-194-edit-lease-desktop-e2e-bootstrap";

// ---------------------------------------------------------------------------
// Programmable Proxy for Lease Telemetry, 503 Degrade & Hung-Server Tests
// ---------------------------------------------------------------------------

type ProxyPauseGate = Arc<Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>>;

#[derive(Clone, Default)]
struct LeaseProxyControls {
    post_edit_lease_count: Arc<AtomicUsize>,
    delete_edit_lease_count: Arc<AtomicUsize>,
    get_edit_lease_count: Arc<AtomicUsize>,
    get_workspace_leases_count: Arc<AtomicUsize>,
    fail_post_edit_lease_503: Arc<AtomicBool>,
    override_post_edit_lease_error: Arc<Mutex<Option<(u16, String, String)>>>,
    delay_delete_edit_lease_ms: Arc<AtomicU64>,
    delay_delete_response_ms: Arc<AtomicU64>,
    pause_post_edit_lease_gate: ProxyPauseGate,
    pause_delete_response_gate: ProxyPauseGate,
    captured_lease_requests: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl LeaseProxyControls {
    fn reset_counts(&self) {
        self.post_edit_lease_count.store(0, Ordering::SeqCst);
        self.delete_edit_lease_count.store(0, Ordering::SeqCst);
        self.get_edit_lease_count.store(0, Ordering::SeqCst);
        self.get_workspace_leases_count.store(0, Ordering::SeqCst);
        self.captured_lease_requests.lock().unwrap().clear();
    }

    fn arm_post_pause_gate(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.pause_post_edit_lease_gate.lock().unwrap() =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn arm_delete_response_pause_gate(
        &self,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.pause_delete_response_gate.lock().unwrap() =
            Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    fn post_count(&self) -> usize {
        self.post_edit_lease_count.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_edit_lease_count.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct LeaseProxyState {
    upstream_base_url: String,
    http: Client,
    controls: LeaseProxyControls,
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

    if is_single_lease || is_list_leases {
        let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
        state
            .controls
            .captured_lease_requests
            .lock()
            .unwrap()
            .push((method.as_str().to_owned(), path_and_query.clone(), body_str));
    }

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
        if let Some((status_code, err_code, err_msg)) = state
            .controls
            .override_post_edit_lease_error
            .lock()
            .unwrap()
            .take()
        {
            let body = serde_json::to_vec(&json!({
                "error": {
                    "code": err_code,
                    "message": err_msg
                }
            }))
            .unwrap();
            return Response::builder()
                .status(AxumStatusCode::from_u16(status_code).unwrap())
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

    if is_single_lease && method == axum::http::Method::DELETE {
        let resp_delay_ms = state
            .controls
            .delay_delete_response_ms
            .load(Ordering::SeqCst);
        if resp_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(resp_delay_ms)).await;
        }
        let pause_gate = state
            .controls
            .pause_delete_response_gate
            .lock()
            .unwrap()
            .take();
        if let Some((entered, release)) = pause_gate {
            entered.notify_one();
            release.notified().await;
        }
    }

    let mut builder = Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(resp_bytes)).unwrap()
}

// ---------------------------------------------------------------------------
// Live In-Process DPoP Server & Desktop Stack Harness
// ---------------------------------------------------------------------------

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

struct DesktopStack {
    state: Arc<DesktopAppState>,
    editor: Arc<EditorRuntimeManager>,
    editor_io: Arc<EditorIoService>,
    lok: Arc<LokBridgeManager>,
}

struct EditLeaseHarness {
    server_url: String,
    proxy_url: String,
    proxy_controls: LeaseProxyControls,
    identity_store: Arc<InMemoryIdentityStore>,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
    _proxy_handle: tokio::task::JoinHandle<()>,
}

impl EditLeaseHarness {
    async fn spawn() -> Self {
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
        config.totp_max_attempts = 20;
        config.totp_rate_limit_window_secs = 180;
        config.require_pq_hybrid_kem = true;
        config.require_device_pop = true;

        let state = AppState::with_stores(
            Arc::new(config),
            Arc::clone(&identity_store) as Arc<dyn veil_server::IdentityStore>,
            policy_store,
            key_vault,
            audit_store,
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
            server_url,
            proxy_url,
            proxy_controls,
            identity_store,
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
        let admin_cfg = self.work_dir.path().join("cfg_admin_lease_e2e");
        let admin_dev = DeviceId::new("dev_admin_lease_01").unwrap();
        let admin_pass = "AdminLeaseDpop!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in = ScriptedSecretInput::from_stdin_lines(["AdminLeasePw!2026", &code]);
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

    async fn create_workspace(
        &self,
        admin: &mut AdminActor,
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

    fn build_desktop_stack_with_heartbeat(
        &self,
        config_dir: &Path,
        use_proxy: bool,
        heartbeat_interval: Duration,
    ) -> DesktopStack {
        let server_url = if use_proxy {
            self.proxy_url.clone()
        } else {
            self.server_url.clone()
        };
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
        }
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

    async fn create_markdown_doc(
        &self,
        stack: &DesktopStack,
        owner: &ProvisionedUser,
        ws_id: &str,
        title: &str,
    ) -> String {
        self.step_up(&stack.state, owner).await;
        let created = wiki_create_page_inner(
            &stack.state,
            CreateWikiPageRequest {
                workspace_id: ws_id.to_owned(),
                virtual_path: format!("/{title}.md"),
                initial_content: SecretText::new("# Initial Secret Plan\n\nBody text."),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
                device_id: Some(owner.device_id.clone()),
                passphrase: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap();
        created.resource_id
    }

    async fn create_docx_doc(
        &self,
        stack: &DesktopStack,
        owner: &ProvisionedUser,
        ws_id: &str,
        title: &str,
    ) -> String {
        self.step_up(&stack.state, owner).await;
        let created = create_office_document_inner(
            &stack.state,
            CreateOfficeDocumentRequest {
                workspace_id: ws_id.to_owned(),
                folder_path: "/".to_owned(),
                title: title.to_owned(),
                format: OfficeDocumentFormat::Docx,
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
                device_id: Some(owner.device_id.clone()),
                passphrase: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap();
        created.resource_id
    }

    async fn server_get_lease_active(
        &self,
        user: &ProvisionedUser,
        ws_id: &str,
        res_id: &str,
    ) -> Option<String> {
        let store = SessionStore::new(user.config_dir.clone());
        let sess = store.load_for_server(&self.server_url).unwrap();
        let dev = DeviceId::new(&user.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp = reg.register_secret(ks.unlock(&SecretText::new(&user.passphrase), &reg).unwrap());
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(dev, kp);
        let resp = api
            .get_document_edit_lease(
                &sess.access_token,
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(res_id).unwrap(),
            )
            .await
            .unwrap();
        if resp.active {
            resp.lease.map(|l| l.holder_user_id)
        } else {
            None
        }
    }

    async fn wait_for_lease_released(
        &self,
        observer: &ProvisionedUser,
        ws_id: &str,
        res_id: &str,
    ) -> bool {
        for _ in 0..30 {
            if self
                .server_get_lease_active(observer, ws_id, res_id)
                .await
                .is_none()
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Test 1: Open Acquires Lease, Conflict Reporting, Hub List, Zero-Knowledge & 503 Degrade
// ---------------------------------------------------------------------------

#[tokio::test]
async fn edit_lease_open_acquires_reports_conflict_degrades_on_503_and_preserves_zero_knowledge() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t1",
            "alice.t1@veil.test",
            "AliceLeasePw!1",
            "dev_alice_t1",
            "AliceVaultPass!1",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t1",
            "bob.t1@veil.test",
            "BobLeasePw!1",
            "dev_bob_t1",
            "BobVaultPass!1",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease Alpha")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, true, Duration::from_secs(45));

    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let secret_title = "TopSecretBoardAcquisition2026";
    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, secret_title)
        .await;

    harness.proxy_controls.reset_counts();

    // 1. Alice opens editable document -> acquires lease & starts heartbeat.
    let alice_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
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

    let alice_lease = alice_open
        .document
        .edit_lease
        .clone()
        .expect("editable open must attach advisory edit_lease");
    assert!(alice_lease.acquired);
    assert!(alice_lease.is_self);
    assert_eq!(alice_lease.holder_user_id, alice.user_id);
    assert_eq!(alice_lease.workspace_id, ws_id);
    assert_eq!(alice_lease.resource_id, md_res_id);
    assert!(alice_lease.expires_at > alice_lease.acquired_at);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Zero secret leakage: JSON and Debug must NEVER contain `lease_token` or `holder_device_id`.
    let serialized_doc = serde_json::to_string(&alice_open.document).unwrap();
    assert!(!serialized_doc.contains("lease_token"));
    assert!(!serialized_doc.contains("holder_device_id"));
    let dbg_lease = format!("{alice_lease:?}");
    assert!(!dbg_lease.contains("lease_token"));

    // 2. Bob opens the same document -> sees advisory conflict (`acquired: false`, `holder == alice`).
    let bob_open = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_lease = bob_open
        .document
        .edit_lease
        .clone()
        .expect("conflict open must report active holder metadata");
    assert!(!bob_lease.acquired);
    assert!(!bob_lease.is_self);
    assert_eq!(bob_lease.holder_user_id, alice.user_id);
    assert_eq!(bob_stack.state.active_edit_lease_heartbeat_count(), 0);

    // 3. Hub presence listing returns opaque active lease entries (`is_self` accurate per caller).
    let alice_list = list_workspace_edit_leases_inner(
        &alice_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: Some(50),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(alice_list.leases.len(), 1);
    assert_eq!(alice_list.leases[0].resource_id, md_res_id);
    assert_eq!(alice_list.leases[0].holder_user_id, alice.user_id);
    assert!(alice_list.leases[0].is_self);
    assert!(!alice_list.truncated);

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
    assert_eq!(bob_list.leases.len(), 1);
    assert!(!bob_list.leases[0].is_self);
    let list_json = serde_json::to_string(&bob_list).unwrap();
    assert!(!list_json.contains("lease_token"));
    assert!(!list_json.contains(secret_title));

    // Strict zero-knowledge check on wire captures: ZERO filenames/titles ever sent to lease routes!
    let captured = harness
        .proxy_controls
        .captured_lease_requests
        .lock()
        .unwrap()
        .clone();
    assert_ne!(captured.len(), 0);
    for (_, pq, body) in &captured {
        assert!(!pq.contains(secret_title));
        assert!(!body.contains(secret_title));
        assert!(!pq.contains(".md"));
        assert!(!body.contains(".md"));
    }

    // 4. Simulated 503 outage on lease endpoint NEVER blocks document open.
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(true, Ordering::SeqCst);
    let bob_degraded = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert!(bob_degraded.document.edit_lease.is_none());
    assert_eq!(bob_stack.state.active_edit_lease_heartbeat_count(), 0);
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(false, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Test 2: Genuine `read_only` (Basic/Markdown + LOK) & `skip_edit_lease` ("Edit Anyway")
// ---------------------------------------------------------------------------

#[tokio::test]
async fn read_only_and_skip_edit_lease_postures_enforce_fail_closed_mutations_without_killing_lok()
{
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t2",
            "alice.t2@veil.test",
            "AliceLeasePw!2",
            "dev_alice_t2",
            "AliceVaultPass!2",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t2",
            "bob.t2@veil.test",
            "BobLeasePw!2",
            "dev_bob_t2",
            "BobVaultPass!2",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease ReadOnly")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, true, Duration::from_secs(45));

    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "ReadOnlyNotes")
        .await;
    let docx_res_id = harness
        .create_docx_doc(&alice_stack, &alice, &ws_id, "QuarterlyBoard.docx")
        .await;

    // Alice opens both documents editable so she holds both leases.
    let _alice_md = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _alice_docx = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: docx_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    // 1. Bob opens Markdown with `read_only: true`.
    harness.proxy_controls.reset_counts();
    let bob_ro_md = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: true,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(
        bob_ro_md.document.access_mode,
        CapabilityAccessMode::ViewOnly
    );
    assert!(bob_ro_md.document.edit_lease.is_none());
    assert_eq!(bob_stack.state.active_edit_lease_heartbeat_count(), 0);

    // Read works on read-only Markdown.
    let ro_md_id = bob_ro_md.document.document_session_id;
    let read_buf = bob_stack
        .editor
        .get_buffer_for_session(&bob_stack.state, ro_md_id, Some(bob_sid))
        .unwrap();
    assert_eq!(read_buf.document_session_id, ro_md_id);

    // ALL mutating/save/draft/conflict operations MUST fail closed with CapabilityDenied!
    let edit_err = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: ro_md_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "tampered".to_owned(),
                },
            },
        )
        .unwrap_err();
    assert!(matches!(edit_err, DesktopError::CapabilityDenied(_)));

    let save_err = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: ro_md_id,
                passphrase: None,
                device_id: None,
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(save_err, DesktopError::CapabilityDenied(_)));

    let draft_err = save_document_draft_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: ro_md_id,
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("tampered draft")),
            force: true,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(draft_err, DesktopError::CapabilityDenied(_)));

    harness.step_up(&bob_stack.state, &bob).await;
    let copy_err = save_document_as_copy_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: ro_md_id,
            device_id: Some(bob.device_id.clone()),
            markdown_content: Some(SecretText::new("forked copy")),
            cipher_suite: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(copy_err, DesktopError::CapabilityDenied(_)));

    let reload_err = reload_document_session_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: ro_md_id,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(reload_err, DesktopError::CapabilityDenied(_)));

    let overwrite_err = force_overwrite_document_session_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: ro_md_id,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
            confirm_overwrite: true,
            markdown_content: Some(SecretText::new("forced overwrite")),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(overwrite_err, DesktopError::CapabilityDenied(_)));

    // 2. Bob opens `.docx` with `read_only: true` via LOK (`InProcessMockPipe`).
    harness.proxy_controls.reset_counts();
    let bob_ro_lok = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res_id.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: true,
                read_only: true,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(
        bob_ro_lok.document.access_mode,
        CapabilityAccessMode::ViewOnly
    );
    assert!(bob_ro_lok.document.edit_lease.is_none());
    let ro_lok_id = bob_ro_lok.document.document_session_id;

    // Rendering tile works on read-only LOK tab.
    let tile = bob_stack
        .lok
        .render_tile(
            &bob_stack.state,
            LokRenderTileRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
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

    // ALL mutating LOK commands fail closed with CapabilityDenied WITHOUT killing the tab!
    let key_err = bob_stack
        .lok
        .post_key(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'A'),
                key_code: 0,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(key_err, DesktopError::CapabilityDenied(_)));

    let mouse_err = bob_stack
        .lok
        .post_mouse(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostMouseRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
                event_type: LokMouseEventType::MouseButtonDown,
                x_twips: 100,
                y_twips: 100,
                count: 1,
                buttons: 1,
                modifier: 0,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(mouse_err, DesktopError::CapabilityDenied(_)));

    let uno_err = bob_stack
        .lok
        .post_uno_command(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostUnoCommandRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
                command: ".uno:Bold".to_owned(),
                arguments_json: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(uno_err, DesktopError::CapabilityDenied(_)));

    let formula_err = bob_stack
        .lok
        .set_cell_formula(
            &bob_stack.state,
            &NoopLokEventSink,
            LokSetCellFormulaRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
                cell_address: Some("A1".to_owned()),
                formula: SecretText::new("=1+1"),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(formula_err, DesktopError::CapabilityDenied(_)));

    let sel_err = bob_stack
        .lok
        .select_text(
            &bob_stack.state,
            &NoopLokEventSink,
            LokSelectTextRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
                selection_type: LokTextSelectionType::Start,
                x_twips: 100,
                y_twips: 100,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(sel_err, DesktopError::CapabilityDenied(_)));

    let reset_sel_err = bob_stack
        .lok
        .reset_selection(
            &bob_stack.state,
            &NoopLokEventSink,
            LokDocumentSessionRefRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(reset_sel_err, DesktopError::CapabilityDenied(_)));

    let lok_save_err = bob_stack
        .lok
        .save_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: ro_lok_id,
                passphrase: None,
                device_id: None,
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(lok_save_err, DesktopError::CapabilityDenied(_)));

    // Healthy read-only LOK tab MUST still be alive and renderable after rejected mutations!
    assert!(bob_stack.lok.is_document_active(ro_lok_id));
    let tile_after = bob_stack
        .lok
        .render_tile(
            &bob_stack.state,
            LokRenderTileRequest {
                document_session_id: ro_lok_id,
                expected_session_id: Some(bob_sid),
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
    assert!(!tile_after.rgba_bytes.is_empty());

    // 3. Bob opens Markdown with `skip_edit_lease: true` ("Edit Anyway"):
    //    skips POST .../edit-lease, does NOT steal Alice's lease, does NOT start a heartbeat,
    //    and opens fully Editable!
    harness.proxy_controls.reset_counts();
    let bob_anyway = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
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
    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(
        bob_anyway.document.access_mode,
        CapabilityAccessMode::Editable
    );
    assert!(bob_anyway.document.edit_lease.is_none());
    assert_eq!(bob_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .as_deref(),
        Some(alice.user_id.as_str())
    );
}

// ---------------------------------------------------------------------------
// Test 3: Background Heartbeat Renewal & Immediate Stop on Conflict Loss
// ---------------------------------------------------------------------------

#[tokio::test]
async fn heartbeat_renews_lease_and_stops_immediately_when_lease_is_force_released_and_taken() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t3",
            "alice.t3@veil.test",
            "AliceLeasePw!3",
            "dev_alice_t3",
            "AliceVaultPass!3",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t3",
            "bob.t3@veil.test",
            "BobLeasePw!3",
            "dev_bob_t3",
            "BobVaultPass!3",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease Heartbeat")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "admin")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_millis(75),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, false, Duration::from_secs(45));

    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "HeartbeatDoc")
        .await;

    harness.proxy_controls.reset_counts();
    let opened = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(opened.edit_lease.as_ref().is_some_and(|l| l.acquired));
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Wait for >= 3 POST .../edit-lease calls (1 initial + >= 2 renewals).
    let mut observed_renewals = false;
    for _ in 0..30 {
        if harness.proxy_controls.post_count() >= 3 {
            observed_renewals = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        observed_renewals,
        "expected >= 3 lease POSTs (initial + renewals), got {}",
        harness.proxy_controls.post_count()
    );

    // Workspace Admin Bob force-releases Alice's lease and immediately acquires it himself.
    harness.step_up(&bob_stack.state, &bob).await;
    // Pause Alice's next heartbeat POST at the proxy so it cannot race between Bob's
    // force-release and Bob's takeover under CI load.
    let (entered_hb, release_hb) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb.notified().await;

    let forced = release_document_edit_lease_inner(
        &bob_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(bob_sid),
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

    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: Some(120),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired);
    assert!(bob_acq.is_self);

    // Release Alice's paused heartbeat POST -> sees `acquired: false` (held by Bob) -> stops immediately!
    release_hb.notify_one();
    let mut stopped = false;
    for _ in 0..30 {
        if alice_stack.state.active_edit_lease_heartbeat_count() == 0 {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(stopped, "Alice's heartbeat must stop after conflict loss");

    let count_after_stop = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        harness.proxy_controls.post_count(),
        count_after_stop,
        "stopped heartbeat must never send additional renewals"
    );
}

// ---------------------------------------------------------------------------
// Test 4: All Teardown Paths (Duplicate Tabs, Close, Bounded Lock w/ 5s Hang,
//         Logout, Workspace Switch, Self-Revocation, Display-Protection Block)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_teardown_paths_cancel_heartbeats_release_leases_and_never_block_ram_purge() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t4",
            "alice.t4@veil.test",
            "AliceLeasePw!4",
            "dev_alice_t4",
            "AliceVaultPass!4",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t4",
            "bob.t4@veil.test",
            "BobLeasePw!4",
            "dev_bob_t4",
            "BobVaultPass!4",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease Teardown")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_millis(90),
    );
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "TeardownDoc")
        .await;

    // 4a. Duplicate-tab refcounting: opening 2 tabs for the same resource and closing 1 MUST
    //     keep the lease alive until the second tab closes!
    let tab1 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let tab2 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 2);

    harness.proxy_controls.reset_counts();
    let _ = alice_stack
        .state
        .close_document_session(tab1.document_session_id)
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        harness.proxy_controls.delete_count(),
        0,
        "closing first of two tabs for same resource must NOT release lease"
    );
    assert_eq!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .as_deref(),
        Some(alice.user_id.as_str())
    );

    let _ = alice_stack
        .state
        .close_document_session(tab2.document_session_id)
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .wait_for_lease_released(&bob, &ws_id, &md_res_id)
            .await,
        "closing last tab for resource must release server lease"
    );

    // 4b. Workspace switch releases active lease and cancels heartbeat.
    let _ws_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    let _ = alice_stack.state.purge_documents_for_workspace_switch();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .wait_for_lease_released(&bob, &ws_id, &md_res_id)
            .await,
        "workspace switch must release server lease"
    );

    // 4c. `lock_session_with_bounded_draft_flush` (normal fast server): releases immediately & scrubs RAM.
    let _lock_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    let lock_resp = lock_session_with_bounded_draft_flush(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
    )
    .await;
    assert_eq!(lock_resp.status, SessionLifecycleStatus::Locked);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "lock_session_with_bounded_draft_flush must release lease before RAM purge"
    );

    // 4d. `lock_session_with_bounded_draft_flush` with a 5s HUNG server on DELETE .../edit-lease:
    //     MUST STILL complete within IDLE_LOCK_DRAFT_FLUSH_TIMEOUT (1,500ms) and scrub RAM!
    let _alice_sid2 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _hung_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(5_000, Ordering::SeqCst);
    let started = Instant::now();
    let hung_lock = lock_session_with_bounded_draft_flush(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
    )
    .await;
    let elapsed = started.elapsed();
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(0, Ordering::SeqCst);
    assert_eq!(hung_lock.status, SessionLifecycleStatus::Locked);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        elapsed < Duration::from_millis(2_400),
        "hung DELETE .../edit-lease must NEVER push lock_session past bounded timeout (took {elapsed:?})"
    );
    let sess_after_lock = alice_stack.state.session_state();
    assert_eq!(sess_after_lock.status, SessionLifecycleStatus::Locked);
    assert!(!sess_after_lock.vault_unlocked);
    assert_eq!(sess_after_lock.open_document_sessions.len(), 0);

    // 4e. `logout` cancels heartbeats immediately and server cascade-releases lease.
    let _alice_sid3 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _logout_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    let logout_resp = alice_stack.state.logout().await.unwrap();
    assert!(logout_resp.session_revoked);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "logout must cascade-release active leases on server"
    );

    // 4e-2. Window close (`purge_all_for_window_close_with_lease_release`): releases active lease
    //       within bounded budget BEFORE purging RAM, leaving 0 heartbeats & Locked session.
    let _alice_sid_win = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _win_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    let win_purge = alice_stack
        .state
        .purge_all_for_window_close_with_lease_release()
        .await;
    assert_eq!(win_purge.purged_document_sessions, 1);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(
        alice_stack.state.session_state().status,
        SessionLifecycleStatus::Locked
    );
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "approved window close must release server lease before RAM purge"
    );

    // 4f. Display-protection block: synchronously zeroizes unlocked_vault + docs BEFORE returning
    //     AND dispatches pre-signed non-blocking DELETE .../edit-lease to clear server lease!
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
    alice_stack
        .state
        .attach_display_protection(Arc::clone(&dp_mgr));

    let _alice_sid4 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _dp_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);
    assert_eq!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .as_deref(),
        Some(alice.user_id.as_str())
    );

    protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_detected");
    handle_display_protection_loss(&alice_stack.state, &dp_mgr, |_, _| {});

    // Vault & documents MUST be synchronously purged BEFORE returning, while session stays Authenticated.
    let dp_state = alice_stack.state.session_state();
    assert_eq!(dp_state.status, SessionLifecycleStatus::Authenticated);
    assert!(
        !dp_state.vault_unlocked,
        "display-protection loss must synchronously zeroize unlocked_vault"
    );
    assert_eq!(dp_state.open_document_sessions.len(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert!(
        harness
            .wait_for_lease_released(&bob, &ws_id, &md_res_id)
            .await,
        "pre-signed non-blocking DELETE must release server lease on display-protection loss"
    );

    // 4g. Self-device revocation: cancels heartbeats, purges session to Unauthenticated,
    //     and server cascade-releases active leases for the revoked device.
    protector.queue_query_result(Ok(DisplayCaptureStatus::Protected {
        mode: DisplayCaptureMode::ExcludeFromCapture,
        verified_readback: true,
    }));
    let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_restored");
    let alice_sid5 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _rev_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    harness.step_up(&alice_stack.state, &alice).await;
    let rev_resp = revoke_account_device_inner(
        &alice_stack.state,
        RevokeAccountDeviceRequest {
            device_id: alice.device_id.clone(),
            root_passphrase: None,
            expected_session_id: Some(alice_sid5),
        },
    )
    .await
    .unwrap();
    assert!(rev_resp.revoked_current_device);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(
        alice_stack.state.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "self-device revocation must cascade-release leases on server"
    );
}

// ---------------------------------------------------------------------------
// Test 5: `expected_session_id` Rejection & Admin/Step-Up Force-Release AuthZ
// ---------------------------------------------------------------------------

#[tokio::test]
async fn expected_session_id_is_enforced_and_force_release_requires_owner_admin_with_fresh_step_up()
{
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t5",
            "alice.t5@veil.test",
            "AliceLeasePw!5",
            "dev_alice_t5",
            "AliceVaultPass!5",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t5",
            "bob.t5@veil.test",
            "BobLeasePw!5",
            "dev_bob_t5",
            "BobVaultPass!5",
        )
        .await;
    let charlie = harness
        .provision_user(
            "charlie_t5",
            "charlie.t5@veil.test",
            "CharlieLeasePw!5",
            "dev_charlie_t5",
            "CharlieVaultPass!5",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease AuthZ")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &charlie, "editor")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, true, Duration::from_secs(45));
    let charlie_stack = harness.build_desktop_stack_with_heartbeat(
        &charlie.config_dir,
        true,
        Duration::from_secs(45),
    );

    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;
    let charlie_sid = harness
        .login_and_unlock(&charlie_stack.state, &charlie)
        .await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "ForceReleaseDoc")
        .await;

    // Bob acquires the lease.
    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: Some(120),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired);

    // 1. Mismatched `expected_session_id` fails closed locally on ALL 3 IPC commands with ZERO server hits.
    let wrong_sid = Uuid::new_v4();
    harness.proxy_controls.reset_counts();

    let acq_mismatch = acquire_document_edit_lease_inner(
        &alice_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(acq_mismatch, DesktopError::SessionLocked(_)));

    let rel_mismatch = release_document_edit_lease_inner(
        &alice_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: false,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rel_mismatch, DesktopError::SessionLocked(_)));

    let list_mismatch = list_workspace_edit_leases_inner(
        &alice_stack.state,
        ListWorkspaceEditLeasesRequest {
            workspace_id: ws_id.clone(),
            limit: None,
            expected_session_id: Some(wrong_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(list_mismatch, DesktopError::SessionLocked(_)));

    assert_eq!(harness.proxy_controls.post_count(), 0);
    assert_eq!(harness.proxy_controls.delete_count(), 0);
    assert_eq!(
        harness
            .proxy_controls
            .get_workspace_leases_count
            .load(Ordering::SeqCst),
        0
    );

    // 2. Non-admin Editor (Charlie) with fresh step-up calling force=true -> rejected 403!
    harness.step_up(&charlie_stack.state, &charlie).await;
    let charlie_err = release_document_edit_lease_inner(
        &charlie_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(charlie_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(charlie_err, DesktopError::Server { status: 403, .. }),
        "non-admin force release must fail with 403, got {charlie_err:?}"
    );
    assert_eq!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .as_deref(),
        Some(bob.user_id.as_str())
    );

    // 3. Owner (Alice) WITHOUT fresh step-up calling force=true -> fails closed locally with TotpRequired!
    harness.clock.advance_secs(360);
    harness.proxy_controls.reset_counts();
    let no_step_up_err = release_document_edit_lease_inner(
        &alice_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(no_step_up_err, DesktopError::TotpRequired(_)));
    assert_eq!(harness.proxy_controls.delete_count(), 0);

    // 4. Owner (Alice) WITH fresh step-up calling force=true -> succeeds!
    //    Re-acquire Bob's lease first in case clock advance expired it.
    let _ = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: Some(120),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    harness.step_up(&alice_stack.state, &alice).await;
    let forced_ok = release_document_edit_lease_inner(
        &alice_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced_ok.released);
    assert!(forced_ok.forced);
    assert_eq!(
        forced_ok.previous_holder_user_id.as_deref(),
        Some(bob.user_id.as_str())
    );
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// Test 6 (Regression — Probes 4b & 4c + Post-Commit Step-Up TTL):
// Fast Heartbeat + Delayed DELETE Return Latency, `released == false` Zombie
// Heartbeat Prevention, and Post-Commit Force-Release Step-Up Continuity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn explicit_self_release_cancels_fast_heartbeat_before_delayed_delete_and_handles_released_false()
 {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t6",
            "alice.t6@veil.test",
            "AliceLeasePw!6",
            "dev_alice_t6",
            "AliceVaultPass!6",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_t6",
            "bob.t6@veil.test",
            "BobLeasePw!6",
            "dev_bob_t6",
            "BobVaultPass!6",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Lease Race Regression")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "admin")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_millis(20),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, true, Duration::from_secs(45));

    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "FastHeartbeatRace")
        .await;

    // 6a (Probe 4b regression): Fast 20ms heartbeat + 120ms DELETE return latency AFTER server
    //    commits DELETE -> release(force=false) MUST cancel heartbeat BEFORE sending DELETE so
    //    no tick can re-acquire the lease during the 120ms return window.
    let doc1 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc1.edit_lease.as_ref().is_some_and(|l| l.acquired));
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Let the 20ms heartbeat execute at least two renewals so it is actively ticking.
    tokio::time::sleep(Duration::from_millis(80)).await;

    harness
        .proxy_controls
        .delay_delete_response_ms
        .store(120, Ordering::SeqCst);
    let rel1 = release_document_edit_lease_inner(
        &alice_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: false,
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    harness
        .proxy_controls
        .delay_delete_response_ms
        .store(0, Ordering::SeqCst);

    assert!(rel1.released);
    assert!(!rel1.forced);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    let posts_after_rel1 = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        harness.proxy_controls.post_count(),
        posts_after_rel1,
        "no background heartbeat POST may fire after explicit self-release"
    );
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "server lease must remain inactive after delayed-response self-release (Probe 4b)"
    );
    alice_stack
        .state
        .close_document_session(doc1.document_session_id)
        .unwrap();

    // 6b (Probe 4c regression): Admin (Bob) force-releases Alice's lease without re-acquiring,
    //    then Alice explicitly calls release(force=false) -> returns released == false, MUST
    //    cancel Alice's local heartbeat (count == 0), clear summary.edit_lease, and never
    //    re-acquire the lease on subsequent ticks!
    let doc2 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc2.edit_lease.as_ref().is_some_and(|l| l.acquired));
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Use a fresh stack with 350ms heartbeat (and complete Bob's TOTP step-up BEFORE Alice opens)
    // so Bob's single loopback force-release never races Alice's first heartbeat tick even under
    // loaded 2-core Windows/macOS CI runners, yet remains short enough to prove >= 3 silent
    // heartbeat intervals post-release!
    alice_stack
        .state
        .close_document_session(doc2.document_session_id)
        .unwrap();
    assert!(
        harness
            .wait_for_lease_released(&bob, &ws_id, &md_res_id)
            .await
    );

    let alice_stack_350 = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_millis(350),
    );
    let alice_sid_350 = harness
        .login_and_unlock(&alice_stack_350.state, &alice)
        .await;
    // Complete Bob's step-up BEFORE starting Alice's heartbeat timer so only a single loopback
    // DELETE runs before Alice calls release(force=false).
    harness.step_up(&bob_stack.state, &bob).await;
    let doc2b = alice_stack_350
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc2b.edit_lease.as_ref().is_some_and(|l| l.acquired));
    assert_eq!(alice_stack_350.state.active_edit_lease_heartbeat_count(), 1);

    let bob_force = release_document_edit_lease_inner(
        &bob_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_force.released);
    assert!(bob_force.forced);

    // Alice's heartbeat is still registered locally, while server lease is now absent.
    let alice_rel_false = release_document_edit_lease_inner(
        &alice_stack_350.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: false,
            expected_session_id: Some(alice_sid_350),
        },
    )
    .await
    .unwrap();
    assert!(!alice_rel_false.released);
    assert!(!alice_rel_false.forced);
    assert_eq!(
        alice_stack_350.state.active_edit_lease_heartbeat_count(),
        0,
        "explicit self-release returning released == false MUST cancel local heartbeats (Probe 4c)"
    );
    assert!(
        alice_stack_350
            .state
            .session_state()
            .open_document_sessions
            .iter()
            .all(|d| d.edit_lease.is_none()),
        "explicit self-release returning released == false MUST clear summary.edit_lease"
    );

    // Wait > 3 heartbeat intervals (1100ms vs 350ms) and verify server lease stays inactive.
    let posts_after_rel_false = harness.proxy_controls.post_count();
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        harness.proxy_controls.post_count(),
        posts_after_rel_false,
        "zombie heartbeat must NEVER fire after released == false self-release"
    );
    assert!(
        harness
            .server_get_lease_active(&bob, &ws_id, &md_res_id)
            .await
            .is_none(),
        "server lease must remain inactive after released == false self-release (Probe 4c)"
    );

    // 6c (Post-commit step-up TTL continuity): If the 300s step-up TTL expires mid-RTT AFTER
    //    `veil-server` has already committed a `force=true` release, `release_document_edit_lease`
    //    MUST still succeed post-commit (using `verify_session_and_display`).
    let _re_acq = acquire_document_edit_lease_inner(
        &alice_stack_350.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: Some(120),
            expected_session_id: Some(alice_sid_350),
        },
    )
    .await
    .unwrap();
    harness.step_up(&bob_stack.state, &bob).await;
    let (del_entered, del_release) = harness.proxy_controls.arm_delete_response_pause_gate();
    let bob_state_clone = Arc::clone(&bob_stack.state);
    let ws_clone = ws_id.clone();
    let res_clone = md_res_id.clone();
    let force_task = tokio::spawn(async move {
        release_document_edit_lease_inner(
            &bob_state_clone,
            ReleaseDocumentEditLeaseRequest {
                workspace_id: ws_clone,
                resource_id: res_clone,
                force: true,
                expected_session_id: Some(bob_sid),
            },
        )
        .await
    });

    del_entered.notified().await;
    // Server has already committed DELETE; advance clock past 300s step-up TTL (while keeping
    // the 3600s access token valid) before returning the HTTP response to Bob.
    harness.clock.advance_secs(310);
    del_release.notify_one();

    let force_res = force_task.await.unwrap().unwrap();
    assert!(force_res.released);
    assert!(force_res.forced);
}

// ---------------------------------------------------------------------------
// Test 7 (Regression — Probe 6b & Workspace Switch):
// Fail-Closed Continuity During Degraded 503 `POST .../edit-lease` on Open
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_document_session_fails_closed_when_purged_during_degraded_503_edit_lease_request() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t7",
            "alice.t7@veil.test",
            "AliceLeasePw!7",
            "dev_alice_t7",
            "AliceVaultPass!7",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Open 503 Continuity")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "Degraded503Purge")
        .await;

    // 7a (Probe 6b): `purge_documents_for_display_protection_loss()` fires while `POST .../edit-lease`
    //    is in flight and subsequently returns `503 SERVICE_UNAVAILABLE` -> MUST fail closed with
    //    `SecurityPolicyViolation` (NEVER `Ok(OpenDocumentSessionDto)`).
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(true, Ordering::SeqCst);
    let (entered_a, release_a) = harness.proxy_controls.arm_post_pause_gate();
    let state_a = Arc::clone(&alice_stack.state);
    let ws_a = ws_id.clone();
    let res_a = md_res_id.clone();
    let dev_a = alice.device_id.clone();
    let open_task_a = tokio::spawn(async move {
        state_a
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_a,
                resource_id: res_a,
                device_id: Some(dev_a),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_a.notified().await;
    let _ = alice_stack
        .state
        .purge_documents_for_display_protection_loss();
    release_a.notify_one();

    let err_a = open_task_a
        .await
        .unwrap()
        .expect_err("display-protection purge during 503 POST .../edit-lease MUST fail closed");
    assert!(
        matches!(err_a, DesktopError::SecurityPolicyViolation(_)),
        "expected SecurityPolicyViolation after display-protection purge during 503 lease check, got {err_a:?}"
    );
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);

    // Re-unlock vault (since display-protection loss zeroized it) for Scenario 7b.
    let unlocked = alice_stack
        .state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);

    // 7b: `purge_documents_for_workspace_switch()` fires while `POST .../edit-lease` is in flight
    //     and subsequently returns `503 SERVICE_UNAVAILABLE` -> MUST fail closed with
    //     `SessionLocked` (NEVER `Ok(OpenDocumentSessionDto)`).
    let (entered_b, release_b) = harness.proxy_controls.arm_post_pause_gate();
    let state_b = Arc::clone(&alice_stack.state);
    let ws_b = ws_id.clone();
    let res_b = md_res_id.clone();
    let dev_b = alice.device_id.clone();
    let open_task_b = tokio::spawn(async move {
        state_b
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_b,
                resource_id: res_b,
                device_id: Some(dev_b),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_b.notified().await;
    let _ = alice_stack.state.purge_documents_for_workspace_switch();
    release_b.notify_one();

    let err_b = open_task_b
        .await
        .unwrap()
        .expect_err("workspace-switch purge during 503 POST .../edit-lease MUST fail closed");
    assert!(
        matches!(err_b, DesktopError::SessionLocked(_)),
        "expected SessionLocked after workspace-switch purge during 503 lease check, got {err_b:?}"
    );
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);

    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(false, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Test 8 (Regression — Tier 5 Rust Security Hardening):
// Fail-Closed on Mid-Open Session/Account Revocation During `POST .../edit-lease`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_document_session_fails_closed_on_mid_open_session_and_account_revocation() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t8",
            "alice.t8@veil.test",
            "AliceLeasePw!8",
            "dev_alice_t8",
            "AliceVaultPass!8",
        )
        .await;

    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Open Revocation Fail-Closed")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "RevocationGate")
        .await;

    let alice_user_id = UserId::new(&alice.user_id).unwrap();
    let alice_device_id = DeviceId::new(&alice.device_id).unwrap();

    // 8a (Live server 401 SESSION_REVOKED): Revoke Alice's server session while `POST .../edit-lease`
    //    is in flight after capability issuance -> MUST close the document session (0 sessions,
    //    0 heartbeats) and fail closed with structured `401 SESSION_REVOKED`.
    let (entered_a, release_a) = harness.proxy_controls.arm_post_pause_gate();
    let state_a = Arc::clone(&alice_stack.state);
    let ws_a = ws_id.clone();
    let res_a = md_res_id.clone();
    let dev_a = alice.device_id.clone();
    let open_task_a = tokio::spawn(async move {
        state_a
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_a,
                resource_id: res_a,
                device_id: Some(dev_a),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_a.notified().await;
    let revoked_sessions = harness
        .identity_store
        .revoke_sessions_for_device(&alice_device_id, harness.clock.now())
        .await
        .unwrap();
    assert!(
        revoked_sessions >= 1,
        "expected active server session bound to Alice's device to be revoked"
    );
    release_a.notify_one();

    let err_a = open_task_a
        .await
        .unwrap()
        .expect_err("mid-open 401 SESSION_REVOKED from POST .../edit-lease MUST fail closed");
    assert!(
        matches!(
            &err_a,
            DesktopError::Server {
                status: 401,
                code,
                ..
            } if code.eq_ignore_ascii_case("SESSION_REVOKED")
        ),
        "expected DesktopError::Server(401 SESSION_REVOKED), got {err_a:?}"
    );
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);

    // 8b (Live server 403 ACCOUNT_SUSPENDED): Re-authenticate Alice, pause mid-open at
    //    `POST .../edit-lease`, transition account to `Suspended` on live `veil-server` ->
    //    MUST close the document session (0 sessions, 0 heartbeats) and fail closed with
    //    structured `403 ACCOUNT_SUSPENDED`.
    let _alice_sid_b = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let (entered_b, release_b) = harness.proxy_controls.arm_post_pause_gate();
    let state_b = Arc::clone(&alice_stack.state);
    let ws_b = ws_id.clone();
    let res_b = md_res_id.clone();
    let dev_b = alice.device_id.clone();
    let open_task_b = tokio::spawn(async move {
        state_b
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_b,
                resource_id: res_b,
                device_id: Some(dev_b),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_b.notified().await;
    harness
        .identity_store
        .set_account_status(
            &alice_user_id,
            AccountStatus::Suspended,
            harness.clock.now(),
        )
        .await
        .unwrap();
    release_b.notify_one();

    let err_b = open_task_b
        .await
        .unwrap()
        .expect_err("mid-open 403 ACCOUNT_SUSPENDED from POST .../edit-lease MUST fail closed");
    assert!(
        matches!(
            &err_b,
            DesktopError::Server {
                status: 403,
                code,
                ..
            } if code.eq_ignore_ascii_case("ACCOUNT_SUSPENDED")
        ),
        "expected DesktopError::Server(403 ACCOUNT_SUSPENDED), got {err_b:?}"
    );
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);

    // 8c (Remaining fail-closed codes + 503 non-blocking contrast): Re-activate suspended account,
    //    verify `SESSION_EXPIRED`, `SESSION_INVALID`, and `ACCOUNT_INACTIVE` all fail closed with
    //    0 sessions & 0 heartbeats, while `503 SERVICE_UNAVAILABLE` remains non-blocking.
    harness
        .identity_store
        .set_account_status(&alice_user_id, AccountStatus::Active, harness.clock.now())
        .await
        .unwrap();
    let _alice_sid_c = harness.login_and_unlock(&alice_stack.state, &alice).await;

    for (status_code, expected_code) in [
        (401_u16, "SESSION_EXPIRED"),
        (401_u16, "SESSION_INVALID"),
        (403_u16, "ACCOUNT_INACTIVE"),
    ] {
        *harness
            .proxy_controls
            .override_post_edit_lease_error
            .lock()
            .unwrap() = Some((
            status_code,
            expected_code.to_owned(),
            format!("simulated {expected_code}"),
        ));
        let err = alice_stack
            .state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: md_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .expect_err("server-confirmed session/account revocation code MUST fail closed");
        assert!(
            matches!(
                &err,
                DesktopError::Server { status, code, .. }
                    if *status == status_code && code.eq_ignore_ascii_case(expected_code)
            ),
            "expected DesktopError::Server({status_code} {expected_code}), got {err:?}"
        );
        assert_eq!(alice_stack.state.open_document_session_count(), 0);
        assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    }

    // Contrast: transient `503 SERVICE_UNAVAILABLE` remains non-blocking (`edit_lease: None`).
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(true, Ordering::SeqCst);
    let degraded_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("transient 503 on POST .../edit-lease must remain non-blocking");
    assert!(degraded_doc.edit_lease.is_none());
    assert_eq!(alice_stack.state.open_document_session_count(), 1);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    alice_stack
        .state
        .close_document_session(degraded_doc.document_session_id)
        .unwrap();
    harness
        .proxy_controls
        .fail_post_edit_lease_503
        .store(false, Ordering::SeqCst);

    // 8d (Live server terminal 403 ACCOUNT_REVOKED): Pause mid-open at `POST .../edit-lease`,
    //    permanently revoke Alice's account on live `veil-server` -> MUST close the document
    //    session (0 sessions, 0 heartbeats) and fail closed with structured `403 ACCOUNT_REVOKED`.
    let (entered_d, release_d) = harness.proxy_controls.arm_post_pause_gate();
    let state_d = Arc::clone(&alice_stack.state);
    let ws_d = ws_id.clone();
    let res_d = md_res_id.clone();
    let dev_d = alice.device_id.clone();
    let open_task_d = tokio::spawn(async move {
        state_d
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_d,
                resource_id: res_d,
                device_id: Some(dev_d),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_d.notified().await;
    harness
        .identity_store
        .set_account_status(&alice_user_id, AccountStatus::Revoked, harness.clock.now())
        .await
        .unwrap();
    release_d.notify_one();

    let err_d = open_task_d
        .await
        .unwrap()
        .expect_err("mid-open 403 ACCOUNT_REVOKED from POST .../edit-lease MUST fail closed");
    assert!(
        matches!(
            &err_d,
            DesktopError::Server {
                status: 403,
                code,
                ..
            } if code.eq_ignore_ascii_case("ACCOUNT_REVOKED")
        ),
        "expected DesktopError::Server(403 ACCOUNT_REVOKED), got {err_d:?}"
    );
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
}

// ---------------------------------------------------------------------------
// Test 9: Deterministic Cross-Platform Async Cancellation Mid-Edit-Lease
//         Acquisition MUST Close Fresh Document Session & Leave Zero Orphan Lease
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_document_session_async_cancellation_mid_edit_lease_closes_session_without_leak() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_t9_cancel",
            "alice.t9.cancel@veil.test",
            "AliceLeasePw!9",
            "dev_alice_t9_cancel",
            "AliceVaultPass!9",
        )
        .await;
    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Cancel Mid Lease WS")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "CancelMidLeaseDoc")
        .await;

    harness.proxy_controls.reset_counts();
    let (entered_post, release_post) = harness.proxy_controls.arm_post_pause_gate();

    let state_clone = Arc::clone(&alice_stack.state);
    let ws_clone = ws_id.clone();
    let res_clone = md_res_id.clone();
    let dev_clone = alice.device_id.clone();
    let open_task = tokio::spawn(async move {
        state_clone
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_clone,
                resource_id: res_clone,
                device_id: Some(dev_clone),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    // Wait until `POST .../edit-lease` is stalled at the proxy AFTER `commit_opened_document_session`.
    entered_post.notified().await;
    assert_eq!(
        alice_stack.state.open_document_session_count(),
        1,
        "document session must already be committed while POST .../edit-lease is stalled"
    );

    // Abort the open future mid-`.await`; RAII `CommittedDocumentSessionGuard` MUST close
    // the freshly committed document session synchronously on drop and spawn best-effort DELETE.
    open_task.abort();
    let join_err = open_task
        .await
        .expect_err("open_task must terminate via async cancellation");
    assert!(
        join_err.is_cancelled(),
        "expected JoinError::is_cancelled(), got {join_err:?}"
    );

    assert_eq!(
        alice_stack.state.open_document_session_count(),
        0,
        "aborting open_document_session mid-edit-lease MUST immediately close ActiveDocumentSession"
    );
    assert_eq!(
        alice_stack.state.active_edit_lease_heartbeat_count(),
        0,
        "aborting open_document_session mid-edit-lease MUST leave zero active heartbeats"
    );

    // Verify the detached best-effort `DELETE .../edit-lease` from Drop completes cleanly,
    // release the proxy gate, and verify zero orphaned lease remains on `veil-server`.
    let mut saw_delete = false;
    for _ in 0..40 {
        if harness.proxy_controls.delete_count() >= 1 {
            saw_delete = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_delete,
        "CommittedDocumentSessionGuard::drop must dispatch best-effort DELETE .../edit-lease"
    );

    release_post.notify_one();
    assert!(
        harness
            .wait_for_lease_released(&alice, &ws_id, &md_res_id)
            .await,
        "cancelled open_document_session must leave zero orphaned edit lease on veil-server"
    );
}

// ---------------------------------------------------------------------------
// Test 10 (Round-1 H-1): Zero Network Wait on Degraded-Security RAM Purge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round1_h1_degraded_security_lock_and_window_close_skip_network_wait() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_r1_h1",
            "alice.r1.h1@veil.test",
            "AliceLeasePw!R1H1",
            "dev_alice_r1_h1",
            "AliceVaultPass!R1H1",
        )
        .await;
    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Round1 H1 WS")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_secs(45),
    );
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
    alice_stack
        .state
        .attach_display_protection(Arc::clone(&dp_mgr));

    let _sid1 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "H1Doc")
        .await;
    let _doc1 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    // Arm 5s blackholed DELETE delay and degrade display protection (`!flush_drafts`).
    harness.proxy_controls.reset_counts();
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(5_000, Ordering::SeqCst);
    protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_detected");

    let t0 = Instant::now();
    let lock_res = lock_session_with_bounded_draft_flush(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
    )
    .await;
    let lock_elapsed = t0.elapsed();
    assert!(
        lock_elapsed < Duration::from_millis(350),
        "H-1: degraded-security lock_session_with_bounded_draft_flush must purge immediately (0ms network wait), took {lock_elapsed:?}"
    );
    assert_eq!(lock_res.purged_document_sessions, 1);
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(
        harness.proxy_controls.delete_count(),
        0,
        "H-1: degraded-security lock must skip network DELETE I/O"
    );

    // Restore display protection, re-open editable document, then degrade display protection
    // again and verify `purge_all_for_window_close_with_lease_release` ALSO skips network wait.
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(0, Ordering::SeqCst);
    dp_mgr
        .protect_synthetic("main", "win32", "window_restored", Ok(()))
        .unwrap();
    let _sid2 = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let _doc2 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 1);

    harness.proxy_controls.reset_counts();
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(5_000, Ordering::SeqCst);
    protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    let _ = dp_mgr.verify_synthetic_query("main", "win32", "capture_detected_2");

    let t1 = Instant::now();
    let close_summary = alice_stack
        .state
        .purge_all_for_window_close_with_lease_release()
        .await;
    let close_elapsed = t1.elapsed();
    harness
        .proxy_controls
        .delay_delete_edit_lease_ms
        .store(0, Ordering::SeqCst);
    assert!(
        close_elapsed < Duration::from_millis(350),
        "H-1: degraded-security window close must purge immediately (0ms network wait), took {close_elapsed:?}"
    );
    assert_eq!(close_summary.purged_document_sessions, 1);
    assert_eq!(alice_stack.state.open_document_session_count(), 0);
    assert_eq!(alice_stack.state.active_edit_lease_heartbeat_count(), 0);
    assert_eq!(
        harness.proxy_controls.delete_count(),
        0,
        "H-1: degraded-security window close must skip network DELETE I/O"
    );
}

// ---------------------------------------------------------------------------
// Test 11 (Round-1 M-6 & M-7): Heartbeat State Sync & Refresh Rotation Race
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round1_m6_m7_heartbeat_syncs_session_state_and_survives_refresh_session_rotation() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_r1_m67",
            "alice.r1.m67@veil.test",
            "AliceLeasePw!R1M67",
            "dev_alice_r1_m67",
            "AliceVaultPass!R1M67",
        )
        .await;
    let bob = harness
        .provision_user(
            "bob_r1_m67",
            "bob.r1.m67@veil.test",
            "BobLeasePw!R1M67",
            "dev_bob_r1_m67",
            "BobVaultPass!R1M67",
        )
        .await;
    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Round1 M6 M7 WS")
        .await;
    harness
        .grant_workspace_member(&alice, &ws_id, &bob, "admin")
        .await;

    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        true,
        Duration::from_millis(60),
    );
    let bob_stack =
        harness.build_desktop_stack_with_heartbeat(&bob.config_dir, false, Duration::from_secs(45));
    let _alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let bob_sid = harness.login_and_unlock(&bob_stack.state, &bob).await;

    let md_res_id = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "M67Doc")
        .await;
    let md_res_2 = harness
        .create_markdown_doc(&alice_stack, &alice, &ws_id, "M67Doc2")
        .await;

    harness.proxy_controls.reset_counts();
    let opened = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let initial_expires = opened.edit_lease.as_ref().unwrap().expires_at;

    // M-6a: Advance server clock by 10s -> heartbeat renewal must update `session_state()` `expires_at`!
    harness.clock.advance_secs(10);
    let mut saw_extended_expiry = false;
    for _ in 0..40 {
        let snap = alice_stack.state.session_state();
        if let Some(doc) = snap
            .open_document_sessions
            .iter()
            .find(|d| d.document_session_id == opened.document_session_id)
            && doc
                .edit_lease
                .as_ref()
                .is_some_and(|l| l.acquired && l.is_self && l.expires_at > initial_expires)
        {
            saw_extended_expiry = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        saw_extended_expiry,
        "M-6: heartbeat renewal must advance ActiveDocumentSession.summary.edit_lease.expires_at"
    );

    // M-7: Heartbeat overlapping `refresh_session()` token rotation!
    // Capture a heartbeat POST mid-flight (already signed with OLD access token T1),
    // rotate T1 -> T2 via `refresh_session()`, then release the paused POST so it receives
    // `401 SESSION_INVALID`. The heartbeat MUST detect token rotation in `session_handle`,
    // retry with T2, and stay alive!
    let (entered_hb, release_hb) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb.notified().await;

    alice_stack
        .state
        .refresh_session()
        .await
        .expect("refresh_session must rotate access token T1 -> T2");

    let posts_before_release = harness.proxy_controls.post_count();
    release_hb.notify_one();

    // Wait for at least 2 MORE POSTs (the immediate retry with T2 + a subsequent tick),
    // proving the heartbeat did NOT die on the stale-token 401!
    let mut survived_rotation = false;
    for _ in 0..50 {
        if harness.proxy_controls.post_count() >= posts_before_release + 2
            && alice_stack.state.active_edit_lease_heartbeat_count() == 1
        {
            survived_rotation = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        survived_rotation,
        "M-7: heartbeat must survive concurrent refresh_session() 401 SESSION_INVALID and keep renewing (heartbeats={}, posts={})",
        alice_stack.state.active_edit_lease_heartbeat_count(),
        harness.proxy_controls.post_count()
    );

    // M-6b: Force-release + takeover by Bob -> Alice's `session_state()` MUST reflect
    // `acquired == false`, `is_self == false`, `holder_user_id == bob.user_id`!
    harness.step_up(&bob_stack.state, &bob).await;
    let (entered_hb2, release_hb2) = harness.proxy_controls.arm_post_pause_gate();
    entered_hb2.notified().await;
    let forced = release_document_edit_lease_inner(
        &bob_stack.state,
        ReleaseDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            force: true,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(forced.released);
    let bob_acq = acquire_document_edit_lease_inner(
        &bob_stack.state,
        AcquireDocumentEditLeaseRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_id.clone(),
            ttl_secs: Some(120),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();
    assert!(bob_acq.acquired && bob_acq.is_self);

    release_hb2.notify_one();
    let mut saw_conflict_in_state = false;
    for _ in 0..40 {
        let snap = alice_stack.state.session_state();
        if let Some(doc) = snap
            .open_document_sessions
            .iter()
            .find(|d| d.document_session_id == opened.document_session_id)
            && doc
                .edit_lease
                .as_ref()
                .is_some_and(|l| !l.acquired && !l.is_self && l.holder_user_id == bob.user_id)
            && alice_stack.state.active_edit_lease_heartbeat_count() == 0
        {
            saw_conflict_in_state = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        saw_conflict_in_state,
        "M-6: heartbeat conflict loss must update session_state().open_document_sessions[].edit_lease to the new holder"
    );

    // M-6c: Terminal 404 during heartbeat MUST clear `summary.edit_lease` to `None`!
    let opened2 = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: md_res_2.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(opened2.edit_lease.as_ref().is_some_and(|l| l.acquired));

    *harness
        .proxy_controls
        .override_post_edit_lease_error
        .lock()
        .unwrap() = Some((404, "NOT_FOUND".to_owned(), "resource removed".to_owned()));

    let mut cleared_on_404 = false;
    for _ in 0..40 {
        let snap = alice_stack.state.session_state();
        if let Some(doc) = snap
            .open_document_sessions
            .iter()
            .find(|d| d.document_session_id == opened2.document_session_id)
            && doc.edit_lease.is_none()
            && alice_stack.state.active_edit_lease_heartbeat_count() == 0
        {
            cleared_on_404 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    assert!(
        cleared_on_404,
        "M-6: terminal 404 on heartbeat must clear summary.edit_lease to None"
    );
}

// ---------------------------------------------------------------------------
// Test 12 (Round-1 M-10): EditorRuntimeManager::open_session Explicit Read-Only
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round1_m10_editor_runtime_open_session_supports_explicit_read_only_fallback() {
    let harness = EditLeaseHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_user(
            "alice_r1_m10",
            "alice.r1.m10@veil.test",
            "AliceLeasePw!R1M10",
            "dev_alice_r1_m10",
            "AliceVaultPass!R1M10",
        )
        .await;
    let ws_id = harness
        .create_workspace(&mut admin, &alice, "Round1 M10 WS")
        .await;
    let alice_stack = harness.build_desktop_stack_with_heartbeat(
        &alice.config_dir,
        false,
        Duration::from_secs(45),
    );
    let alice_sid = harness.login_and_unlock(&alice_stack.state, &alice).await;
    let docx_res_id = harness
        .create_docx_doc(&alice_stack, &alice, &ws_id, "FallbackRoDoc")
        .await;

    // Open document session strictly in read-only mode (`access_mode == ViewOnly`).
    let ro_doc = alice_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: docx_res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: true,
            skip_edit_lease: true,
        })
        .await
        .unwrap();
    assert_eq!(ro_doc.access_mode, CapabilityAccessMode::ViewOnly);
    let _wm = alice_stack
        .state
        .watermark_state()
        .build_document_watermark_spec(
            &alice_stack.state,
            veil_desktop::GetDocumentWatermarkSpecRequest {
                document_session_id: ro_doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();

    // Default `read_only: false` MUST continue failing closed with CapabilityDenied.
    let err = alice_stack.editor.open_session(
        &alice_stack.state,
        veil_desktop::EditorOpenSessionRequest {
            document_session_id: ro_doc.document_session_id,
            expected_session_id: Some(alice_sid),
            read_only: false,
        },
    );
    assert!(
        matches!(err, Err(DesktopError::CapabilityDenied(_))),
        "M-10: non-read_only editor_open_session must still reject ViewOnly fail-closed, got {err:?}"
    );

    // Explicit `read_only: true` (LOK fallback / remount) MUST succeed and reject
    // any subsequent `apply_edit` fail-closed.
    let buf = alice_stack
        .editor
        .open_session(
            &alice_stack.state,
            veil_desktop::EditorOpenSessionRequest {
                document_session_id: ro_doc.document_session_id,
                expected_session_id: Some(alice_sid),
                read_only: true,
            },
        )
        .expect("M-10: explicit read_only=true editor_open_session must succeed on ViewOnly doc");
    assert_eq!(buf.document_session_id, ro_doc.document_session_id);
    assert!(!buf.dirty);

    let edit_err = alice_stack.editor.apply_edit(
        &alice_stack.state,
        EditorApplyEditRequest {
            document_session_id: ro_doc.document_session_id,
            operation: EditorEditOperation::SetDocxParagraphs {
                paragraphs: vec!["forbidden mutation".to_owned()],
            },
        },
    );
    assert!(
        matches!(edit_err, Err(DesktopError::CapabilityDenied(_))),
        "M-10: read_only fallback editor session must still reject mutations fail-closed, got {edit_err:?}"
    );
}
