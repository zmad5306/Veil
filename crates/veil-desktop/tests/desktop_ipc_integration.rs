//! End-to-end integration tests for `veil-desktop` (Issue #33; HLR §4, §5, §7):
//! - Live `veil-server` + `NextcloudSyncBackend` + `DesktopAppState` IPC workflows
//! - State machine transitions (`unauthenticated` -> `pending_totp` -> `authenticated`
//!   -> `locked` -> `authenticated` -> `unauthenticated`)
//! - Strict zero-knowledge IPC serialization boundary (zero raw keys, tokens,
//!   passphrases, passwords, or decrypted plaintext bytes ever serialized across IPC)
//! - Pinned Ed25519 capability verification (`Editable` vs `ViewOnly`, fail-closed on
//!   fingerprint mismatch and expired claims)
//! - Deterministic `PurgeRegistry` teardown zeroization on `close_document_session`,
//!   `lock_session`, `logout`, window close, and application exit.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    CreateWikiPageRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig, DocxDocument,
    EditableDocumentContent, EditorApplyEditRequest, EditorEditOperation, EditorIoCloseRequest,
    EditorIoOpenRequest, EditorIoService, EditorRuntimeManager, ListWorkspaceEntriesRequest,
    LoginRequest, OpenDocumentSessionRequest, ParseActiveWikiDocumentRequest,
    SessionLifecycleStatus, UnlockVaultRequest, VerifyTotpRequest, ViewOnlyDocumentRequest,
    ViewerState, attach_viewer_purge_hook, fetch_view_only_payload_inner,
    open_view_only_descriptor_inner, serialize_document_content,
    validate_embedded_security_configs, wiki_create_page_inner, wiki_parse_active_document_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-desktop-it-bootstrap-secret-2026";
const PLAINTEXT_SENTINEL: &[u8] =
    b"TOP_SECRET_BOARD_MERGER_DOCUMENT_PLAINTEXT_SENTINEL_2026_DO_NOT_LEAK";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

#[derive(Default)]
struct PathGateInner {
    paused_path: Option<String>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Clone, Default)]
struct PathGate {
    inner: Arc<Mutex<PathGateInner>>,
}

impl PathGate {
    fn arm(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut guard = self.inner.lock().unwrap();
        guard.paused_path = Some(path.to_owned());
        guard.arrived = Arc::clone(&arrived);
        guard.release = Arc::clone(&release);
        (arrived, release)
    }

    async fn maybe_pause(&self, path: &str) {
        let handles = {
            let mut guard = self.inner.lock().unwrap();
            if guard.paused_path.as_deref() == Some(path) {
                guard.paused_path = None;
                Some((Arc::clone(&guard.arrived), Arc::clone(&guard.release)))
            } else {
                None
            }
        };
        if let Some((arrived, release)) = handles {
            arrived.notify_one();
            release.notified().await;
        }
    }
}

struct DesktopTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    gate: PathGate,
    confirmed_logout_count: Arc<std::sync::atomic::AtomicUsize>,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl DesktopTestHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5a; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 10;
        config.totp_rate_limit_window_secs = 180;

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            policy_store,
            key_vault,
            audit_store,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();

        let gate = PathGate::default();
        let gate_for_mw = gate.clone();
        let confirmed_logout_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let logout_count_for_mw = Arc::clone(&confirmed_logout_count);
        let router =
            build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
                let gate = gate_for_mw.clone();
                let logout_count = Arc::clone(&logout_count_for_mw);
                async move {
                    let path = req.uri().path().to_owned();
                    let resp: Response = next.run(req).await;
                    if path == "/v1/auth/logout" && resp.status() == StatusCode::NO_CONTENT {
                        logout_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    gate.maybe_pause(&path).await;
                    resp
                }
            }));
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
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            gate,
            confirmed_logout_count,
            _server_handle: server_handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now())
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let secret = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret,
            Some("Veil".to_owned()),
            "desktop-it".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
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
        .unwrap();
        serde_json::from_slice(&stdout_buf).unwrap()
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminBootstrapPassword!99";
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
        let access_token = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        let code = self.generate_totp_code(&totp_secret);

        let confirm: Value = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

        AdminActor {
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn assign_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        user_id: &str,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&admin.totp_secret);
        let step: Value = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        step["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);

        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "user_id": user_id, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn provision_user(
        &self,
        config_dir: &Path,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> (String, String) {
        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg = self
            .run_cli(
                config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await;
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        // Enroll and confirm TOTP via API directly so we retain secret_base32 for live codes.
        let store = SessionStore::new(config_dir.to_path_buf());
        let sess = store.load_required().unwrap();
        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(sess.access_token.expose_secret())
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        drop(sess);

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        let _ = self
            .run_cli(
                config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let _ = self
            .run_cli(
                config_dir,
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

        (user_id, totp_secret)
    }

    fn desktop_state(
        &self,
        config_dir: &Path,
        pinned_fp: Option<String>,
        clock: Option<CliClock>,
    ) -> DesktopAppState {
        DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: self.server_url.clone(),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: config_dir.to_path_buf(),
                sync_root: Some(self.sync_root.path().to_path_buf()),
                storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                    sync_root: None,
                },
                sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: pinned_fp,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            clock.unwrap_or_else(|| self.cli_clock()),
        )
        .unwrap()
    }
}

fn assert_ipc_payload_contains_no_secrets<T: Serialize>(
    label: &str,
    payload: &T,
    forbidden_values: &[&str],
) {
    let encoded = serde_json::to_string(payload).unwrap();
    for secret in forbidden_values {
        assert!(
            !secret.is_empty() && !encoded.contains(secret),
            "IPC payload `{label}` leaked secret value!"
        );
    }
    for forbidden_key in [
        "\"access_token\"",
        "\"refresh_token\"",
        "\"step_up_token\"",
        "\"private_key\"",
        "\"secret_key\"",
        "\"passphrase\"",
        "\"password\"",
        "\"raw_dek\"",
        "\"raw_wkek\"",
    ] {
        assert!(
            !encoded.contains(forbidden_key),
            "IPC payload `{label}` serialized forbidden secret field `{forbidden_key}`: {encoded}"
        );
    }
}

#[tokio::test]
async fn full_desktop_ipc_lifecycle_zero_knowledge_and_teardown_zeroization() {
    // 1. Validate hardened Tauri v2 CSP & minimized capabilities.
    validate_embedded_security_configs().unwrap();

    let h = DesktopTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-cfg");
    let alice_email = "alice@veil.test";
    let alice_password = "AliceDesktopPassword!2026";
    let alice_passphrase = "AliceKeystorePassphrase!9876";
    let alice_device = "dev_alice_desktop_01";

    let (alice_user_id, alice_totp_secret) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    // Create workspace & encrypt a document via veil-cli so desktop opens real encrypted blobs.
    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp_secret);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Board Room",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let input_file = h.work_dir.path().join("merger_plan.pdf");
    fs::write(&input_file, PLAINTEXT_SENTINEL).unwrap();

    h.advance_totp_window();
    let enc_code = h.generate_totp_code(&alice_totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([alice_passphrase.to_owned(), enc_code]);
    let enc_out = h
        .run_cli(
            &alice_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &input_file.display().to_string(),
                "--virtual-path",
                "/Board/Merger_Plan.pdf",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await;
    let resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    // 2. Boot DesktopAppState in a clean desktop config dir containing ONLY Alice's
    //    encrypted device keystore (NO session.json), proving desktop sessions stay
    //    strictly in RAM and never persist plaintext tokens to disk.
    let alice_desktop_cfg = h.work_dir.path().join("alice-desktop-cfg");
    fs::create_dir_all(alice_desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
        alice_desktop_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
    )
    .unwrap();
    let desktop_session_file = alice_desktop_cfg.join("session.json");
    assert!(!desktop_session_file.exists());

    let desktop = h.desktop_state(&alice_desktop_cfg, None, None);

    let status = desktop.app_status();
    assert!(status.csp_enforced);
    assert!(status.sync_root_configured);
    assert_eq!(status.open_document_sessions, 0);

    let initial_session = desktop.session_state();
    assert_eq!(
        initial_session.status,
        SessionLifecycleStatus::Unauthenticated
    );

    // Two-step login: password first -> PendingTotp (zero session.json written).
    let pending = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: None,
        })
        .await
        .unwrap();
    assert_eq!(pending.status, SessionLifecycleStatus::PendingTotp);
    assert!(pending.totp_enrolled);
    assert!(!pending.totp_verified);
    assert_eq!(pending.active_device_id.as_deref(), Some(alice_device));
    assert!(!desktop_session_file.exists());

    // Protected workspace/document commands MUST fail closed while PendingTotp.
    let pending_list_err = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
        })
        .await
        .unwrap_err();
    assert!(matches!(pending_list_err, DesktopError::TotpRequired(_)));

    // Complete MFA via verify_totp -> Authenticated (still zero session.json written).
    h.advance_totp_window();
    let live_code = h.generate_totp_code(&alice_totp_secret);
    let authed = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(live_code),
        })
        .await
        .unwrap();
    assert_eq!(authed.status, SessionLifecycleStatus::Authenticated);
    assert!(authed.totp_verified);
    assert!(authed.step_up_valid);
    assert!(
        !desktop_session_file.exists(),
        "veil-desktop must NEVER persist plaintext tokens to session.json"
    );

    // Grab CLI session tokens strictly as additional sentinels alongside secrets.
    let cli_persisted = SessionStore::new(alice_cfg.clone())
        .load_required()
        .unwrap();
    let raw_access = cli_persisted.access_token.expose_secret().to_owned();
    let raw_refresh = cli_persisted.refresh_token.expose_secret().to_owned();
    let raw_step_up = cli_persisted
        .step_up_token
        .as_ref()
        .unwrap()
        .expose_secret()
        .to_owned();
    let plaintext_str = std::str::from_utf8(PLAINTEXT_SENTINEL).unwrap();
    let forbidden_secrets = [
        alice_password,
        alice_passphrase,
        raw_access.as_str(),
        raw_refresh.as_str(),
        raw_step_up.as_str(),
        plaintext_str,
    ];

    // VFS-safe workspace manifest listing.
    let entries = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
        })
        .await
        .unwrap();
    assert_eq!(entries.display_name, "Board Room");
    assert_eq!(entries.access_mode, CapabilityAccessMode::Editable);
    assert_eq!(entries.entries.len(), 1);
    assert_eq!(entries.entries[0].virtual_path, "/Board/Merger_Plan.pdf");
    assert_eq!(
        entries.entries[0].resource_id.as_deref(),
        Some(resource_id.as_str())
    );
    assert_eq!(entries.entries[0].hydration, "hydrated");
    assert_eq!(entries.entries[0].sync_status, "synced");

    // Open document session strictly in Rust memory.
    let doc_session = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(doc_session.virtual_path, "/Board/Merger_Plan.pdf");
    assert_eq!(doc_session.access_mode, CapabilityAccessMode::Editable);
    assert_eq!(
        doc_session.plaintext_bytes,
        u64::try_from(PLAINTEXT_SENTINEL.len()).unwrap()
    );
    assert_eq!(
        doc_session.plaintext_sha256,
        hex::encode(Sha256::digest(PLAINTEXT_SENTINEL))
    );
    assert_eq!(desktop.open_document_session_count(), 1);

    // Zero-knowledge IPC serialization audit across ALL IPC response payloads.
    let authed_with_doc = desktop.session_state();
    assert_ipc_payload_contains_no_secrets("app_status", &desktop.app_status(), &forbidden_secrets);
    assert_ipc_payload_contains_no_secrets("session_state", &authed_with_doc, &forbidden_secrets);
    assert_ipc_payload_contains_no_secrets("list_workspace_entries", &entries, &forbidden_secrets);
    assert_ipc_payload_contains_no_secrets(
        "open_document_session",
        &doc_session,
        &forbidden_secrets,
    );

    // Close individual document session -> immediate PurgeRegistry::on_file_close().
    let closed = desktop
        .close_document_session(doc_session.document_session_id)
        .unwrap();
    assert!(closed.closed);
    assert!(closed.purged_targets >= 2);
    assert_eq!(closed.remaining_open_sessions, 0);
    assert_eq!(desktop.open_document_session_count(), 0);

    // Open again, then test lock_session -> purges document session & locks state.
    let _doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 1);

    let locked = desktop.lock_session();
    assert_eq!(locked.status, SessionLifecycleStatus::Locked);
    assert_eq!(locked.purged_document_sessions, 1);
    assert!(locked.purged_secret_targets >= 2);
    assert_eq!(desktop.open_document_session_count(), 0);

    // Locked session MUST fail closed on workspace/document commands.
    let locked_err = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(locked_err, DesktopError::SessionLocked(_)));

    // Single-step login with inline TOTP code -> Authenticated -> open doc -> logout purges all.
    h.advance_totp_window();
    let inline_code = h.generate_totp_code(&alice_totp_secret);
    let relogin = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(inline_code)),
        })
        .await
        .unwrap();
    assert_eq!(relogin.status, SessionLifecycleStatus::Authenticated);
    assert!(relogin.totp_verified);

    let _doc3 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id,
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 1);

    let logged_out = desktop.logout().await.unwrap();
    assert!(logged_out.session_revoked);
    assert!(logged_out.local_session_cleared);
    assert_eq!(logged_out.purged_document_sessions, 1);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
}

#[tokio::test]
async fn view_only_capability_and_pinned_ed25519_verification_fail_closed() {
    let h = DesktopTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-cfg-2");
    let bob_cfg = h.work_dir.path().join("bob-cfg-2");

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice2@veil.test",
            "Alice2Password!2026",
            "dev_alice_2",
            "Alice2Passphrase!2026",
        )
        .await;
    let (bob_user_id, bob_totp) = h
        .provision_user(
            &bob_cfg,
            "bob2@veil.test",
            "Bob2Password!2026",
            "dev_bob_2",
            "Bob2Passphrase!2026",
        )
        .await;

    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice_totp),
        "Alice2Passphrase!2026".to_owned(),
    ]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Audit Room",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;
    h.assign_role(&mut admin, &workspace_id, &bob_user_id, "viewer")
        .await;

    let input_file = h.work_dir.path().join("audit_report.pdf");
    fs::write(&input_file, PLAINTEXT_SENTINEL).unwrap();

    h.advance_totp_window();
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([
        "Alice2Passphrase!2026".to_owned(),
        h.generate_totp_code(&alice_totp),
    ]);
    let enc_out = h
        .run_cli(
            &alice_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &input_file.display().to_string(),
                "--virtual-path",
                "/Audit/Report.pdf",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await;
    let resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    // Onboard Bob (viewer -> ViewOnly capability) with O(1) WKEK wrap.
    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        "Alice2Passphrase!2026".to_owned(),
        h.generate_totp_code(&alice_totp),
    ]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &bob_user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // 1. Wrong pinned Ed25519 fingerprint MUST fail closed before decrypting anything.
    let bad_pin_desktop = h.desktop_state(&bob_cfg, Some("0".repeat(64)), None);
    h.advance_totp_window();
    let _ = bad_pin_desktop
        .login(LoginRequest {
            email: "bob2@veil.test".to_owned(),
            password: SecretText::new("Bob2Password!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&bob_totp))),
        })
        .await
        .unwrap();

    let bad_pin_err = bad_pin_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new("Bob2Passphrase!2026")),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_pin_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(bad_pin_desktop.open_document_session_count(), 0);

    // 2. Expired capability claim (client clock far past claim TTL) MUST fail closed.
    let future_clock_src = Arc::clone(&h.clock);
    let expired_clock: CliClock =
        Arc::new(move || future_clock_src.now() + chrono::TimeDelta::seconds(600));
    let expired_desktop = h.desktop_state(&bob_cfg, None, Some(expired_clock));
    h.advance_totp_window();
    let _ = expired_desktop
        .login(LoginRequest {
            email: "bob2@veil.test".to_owned(),
            password: SecretText::new("Bob2Password!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&bob_totp))),
        })
        .await
        .unwrap();
    let expired_err = expired_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: Some(SecretText::new("Bob2Passphrase!2026")),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(expired_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(expired_desktop.open_document_session_count(), 0);

    // 3. Valid TOFU pin succeeds for Bob with strictly enforced ViewOnly access mode,
    //    and app exit hook purges all open document sessions immediately.
    let bob_desktop = h.desktop_state(&bob_cfg, None, None);
    h.advance_totp_window();
    let _ = bob_desktop
        .login(LoginRequest {
            email: "bob2@veil.test".to_owned(),
            password: SecretText::new("Bob2Password!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&bob_totp))),
        })
        .await
        .unwrap();

    let bob_doc = bob_desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id,
            device_id: None,
            passphrase: Some(SecretText::new("Bob2Passphrase!2026")),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(bob_doc.access_mode, CapabilityAccessMode::ViewOnly);
    assert_eq!(bob_desktop.open_document_session_count(), 1);

    let exit_summary = bob_desktop.purge_all_for_app_exit();
    assert_eq!(exit_summary.purged_document_sessions, 1);
    assert!(exit_summary.purged_secret_targets >= 2);
    assert_eq!(bob_desktop.open_document_session_count(), 0);
    assert_eq!(
        bob_desktop.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
}

#[tokio::test]
async fn concurrent_session_switch_and_lock_races_fail_closed() {
    let h = DesktopTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cli_cfg = h.work_dir.path().join("race-alice-cli");
    let bob_cli_cfg = h.work_dir.path().join("race-bob-cli");
    let shared_desktop_cfg = h.work_dir.path().join("race-shared-desktop");
    fs::create_dir_all(shared_desktop_cfg.join("devices")).unwrap();

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cli_cfg,
            "race_alice@veil.test",
            "RaceAlicePass!2026",
            "dev_race_alice",
            "RaceAliceKey!2026",
        )
        .await;
    let (_bob_user_id, bob_totp) = h
        .provision_user(
            &bob_cli_cfg,
            "race_bob@veil.test",
            "RaceBobPass!2026",
            "dev_race_bob",
            "RaceBobKey!2026",
        )
        .await;

    // Copy both users' encrypted device keystores into a single desktop profile directory
    // (simulating shared workstation / account switching; zero session.json exists).
    fs::copy(
        alice_cli_cfg.join("devices/dev_race_alice.keystore.json"),
        shared_desktop_cfg.join("devices/dev_race_alice.keystore.json"),
    )
    .unwrap();
    fs::copy(
        bob_cli_cfg.join("devices/dev_race_bob.keystore.json"),
        shared_desktop_cfg.join("devices/dev_race_bob.keystore.json"),
    )
    .unwrap();

    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice_totp),
        "RaceAliceKey!2026".to_owned(),
    ]);
    let ws_out = h
        .run_cli(
            &alice_cli_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Race Room",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let input_file = h.work_dir.path().join("race_secret.pdf");
    fs::write(&input_file, PLAINTEXT_SENTINEL).unwrap();

    h.advance_totp_window();
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([
        "RaceAliceKey!2026".to_owned(),
        h.generate_totp_code(&alice_totp),
    ]);
    let enc_out = h
        .run_cli(
            &alice_cli_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &input_file.display().to_string(),
                "--virtual-path",
                "/Race/Secret.pdf",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await;
    let resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    let desktop = Arc::new(h.desktop_state(&shared_desktop_cfg, None, None));

    // --- Race A: verify_totp in flight while lock_session runs ---
    let pending = desktop
        .login(LoginRequest {
            email: "race_alice@veil.test".to_owned(),
            password: SecretText::new("RaceAlicePass!2026"),
            totp_code: None,
        })
        .await
        .unwrap();
    assert_eq!(pending.status, SessionLifecycleStatus::PendingTotp);

    h.advance_totp_window();
    let totp_code = h.generate_totp_code(&alice_totp);
    let (arrived, release) = h.gate.arm("/v1/auth/totp/verify");
    let desktop_a = Arc::clone(&desktop);
    let totp_task = tokio::spawn(async move {
        desktop_a
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(totp_code),
            })
            .await
    });
    arrived.notified().await;
    let lock_res = desktop.lock_session();
    assert_eq!(lock_res.status, SessionLifecycleStatus::Locked);
    release.notify_one();

    let totp_err = totp_task.await.unwrap().unwrap_err();
    assert!(matches!(totp_err, DesktopError::SessionLocked(_)));
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Locked
    );
    assert!(!shared_desktop_cfg.join("session.json").exists());

    // --- Race B: Alice starts open_document_session, then logs out & Bob logs in ---
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: "race_alice@veil.test".to_owned(),
            password: SecretText::new("RaceAlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();

    let (arrived, release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let desktop_b = Arc::clone(&desktop);
    let ws_b = workspace_id.clone();
    let res_b = resource_id.clone();
    let open_task = tokio::spawn(async move {
        desktop_b
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_b,
                resource_id: res_b,
                device_id: Some("dev_race_alice".to_owned()),
                passphrase: Some(SecretText::new("RaceAliceKey!2026")),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });
    arrived.notified().await;

    // While Alice's open_document_session is awaiting envelope retrieval, Alice logs out
    // and Bob authenticates on the same DesktopAppState.
    let _ = desktop.logout().await.unwrap();
    h.advance_totp_window();
    let bob_authed = desktop
        .login(LoginRequest {
            email: "race_bob@veil.test".to_owned(),
            password: SecretText::new("RaceBobPass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&bob_totp))),
        })
        .await
        .unwrap();
    assert_eq!(bob_authed.status, SessionLifecycleStatus::Authenticated);
    assert_eq!(bob_authed.username.as_deref(), Some("race_bob@veil.test"));

    release.notify_one();
    let open_err = open_task.await.unwrap().unwrap_err();
    assert!(matches!(open_err, DesktopError::SessionLocked(_)));
    // Bob MUST see zero documents from Alice's aborted open_document_session.
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(desktop.session_state().open_document_sessions.len(), 0);

    // --- Race C: list_workspace_entries in flight while lock_session runs ---
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: "race_alice@veil.test".to_owned(),
            password: SecretText::new("RaceAlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();

    let (arrived, release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let desktop_c = Arc::clone(&desktop);
    let ws_c = workspace_id.clone();
    let list_task = tokio::spawn(async move {
        desktop_c
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: ws_c,
                device_id: Some("dev_race_alice".to_owned()),
                passphrase: Some(SecretText::new("RaceAliceKey!2026")),
            })
            .await
    });
    arrived.notified().await;
    let _ = desktop.lock_session();
    release.notify_one();

    let list_err = list_task.await.unwrap().unwrap_err();
    assert!(matches!(list_err, DesktopError::SessionLocked(_)));
    assert!(!shared_desktop_cfg.join("session.json").exists());
}

#[tokio::test]
async fn wave2_unlock_vault_once_preserves_across_step_up_and_purges_on_teardown() {
    let h = DesktopTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("cli_vault_alice");
    let desktop_cfg = h.work_dir.path().join("desktop_vault_alice");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();

    let (user_id, totp_secret) = h
        .provision_user(
            &cli_cfg,
            "vault_alice@veil.test",
            "VaultAlicePass!2026",
            "dev_vault_alice",
            "VaultKeyPass!2026",
        )
        .await;
    fs::copy(
        cli_cfg.join("devices/dev_vault_alice.keystore.json"),
        desktop_cfg.join("devices/dev_vault_alice.keystore.json"),
    )
    .unwrap();

    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&totp_secret),
        "VaultKeyPass!2026".to_owned(),
    ]);
    let ws_out = h
        .run_cli(
            &cli_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Vault Room",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &user_id, "owner")
        .await;

    let input_file = h.work_dir.path().join("vault_doc.md");
    fs::write(&input_file, PLAINTEXT_SENTINEL).unwrap();
    h.advance_totp_window();
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([
        "VaultKeyPass!2026".to_owned(),
        h.generate_totp_code(&totp_secret),
    ]);
    let enc_out = h
        .run_cli(
            &cli_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &input_file.display().to_string(),
                "--virtual-path",
                "/Docs/VaultDoc.md",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await;
    let resource_id = enc_out["resource_id"].as_str().unwrap().to_owned();

    let secrets = [
        "VaultAlicePass!2026",
        "VaultKeyPass!2026",
        "WrongVaultPass!0000",
        "TOP_SECRET_BOARD_MERGER_DOCUMENT_PLAINTEXT_SENTINEL_2026_DO_NOT_LEAK",
    ];
    let desktop = h.desktop_state(&desktop_cfg, None, None);

    // 1. Login + TOTP -> authenticated, vault_unlocked == false.
    let pending = desktop
        .login(LoginRequest {
            email: "vault_alice@veil.test".to_owned(),
            password: SecretText::new("VaultAlicePass!2026"),
            totp_code: None,
        })
        .await
        .unwrap();
    assert_eq!(pending.status, SessionLifecycleStatus::PendingTotp);
    assert!(!pending.vault_unlocked);

    h.advance_totp_window();
    let authed = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.generate_totp_code(&totp_secret)),
        })
        .await
        .unwrap();
    assert_eq!(authed.status, SessionLifecycleStatus::Authenticated);
    assert!(authed.step_up_valid);
    assert!(!authed.vault_unlocked);
    assert_ipc_payload_contains_no_secrets("verify_totp_authed", &authed, &secrets);

    // 2. Calling keystore commands with passphrase: None while vault is locked -> VaultLocked!
    let list_locked_err = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(list_locked_err, DesktopError::VaultLocked(_)));
    assert_eq!(list_locked_err.ipc_code(), "vault_locked");

    let open_locked_err = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(open_locked_err, DesktopError::VaultLocked(_)));
    assert_eq!(open_locked_err.ipc_code(), "vault_locked");

    // 3. unlock_vault with wrong passphrase -> Crypto ("crypto_error"), vault stays locked.
    let wrong_pw_err = desktop
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("WrongVaultPass!0000"),
            device_id: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(wrong_pw_err, DesktopError::Crypto(_)));
    assert_eq!(wrong_pw_err.ipc_code(), "crypto_error");
    assert!(!desktop.session_state().vault_unlocked);

    // 4. unlock_vault with right passphrase -> vault_unlocked == true, zero secrets serialized.
    let unlocked = desktop
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("VaultKeyPass!2026"),
            device_id: None,
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);
    assert_eq!(
        unlocked.active_device_id.as_deref(),
        Some("dev_vault_alice")
    );
    assert_ipc_payload_contains_no_secrets("unlock_vault_response", &unlocked, &secrets);

    // 5. Multiple consecutive keystore commands succeed with passphrase: None!
    let listed1 = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(listed1.entries.len(), 1);

    let opened1 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened1.virtual_path, "/Docs/VaultDoc.md");

    let opened2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_ne!(opened2.document_session_id, opened1.document_session_id);

    // Create a wiki page with passphrase: None using the session's unlocked vault.
    let created_wiki = wiki_create_page_inner(
        &desktop,
        CreateWikiPageRequest {
            workspace_id: workspace_id.clone(),
            virtual_path: "/Docs/CreatedWithoutPrompt.md".to_owned(),
            initial_content: SecretText::new("# Hello from unlocked vault"),
            passphrase: None,
            device_id: None,
            expected_session_id: unlocked.session_id,
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(created_wiki.virtual_path, "/Docs/CreatedWithoutPrompt.md");

    // 6. CRITICAL: verify_totp step-up refresh MUST preserve vault_unlocked == true!
    h.advance_totp_window();
    let refreshed = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(h.generate_totp_code(&totp_secret)),
        })
        .await
        .unwrap();
    assert_eq!(refreshed.status, SessionLifecycleStatus::Authenticated);
    assert!(refreshed.step_up_valid);
    assert!(
        refreshed.vault_unlocked,
        "verify_totp step-up refresh must preserve unlocked_vault"
    );

    // Subsequent passphrase: None command still succeeds after step-up refresh!
    let listed2 = desktop
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(listed2.entries.len(), 2);

    // 7. lock_session resets vault_unlocked == false and purges session RAM.
    let lock_resp = desktop.lock_session();
    assert_eq!(lock_resp.status, SessionLifecycleStatus::Locked);
    assert!(!desktop.session_state().vault_unlocked);

    // 8. Re-authenticate, unlock vault, verify logout resets vault_unlocked == false.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: "vault_alice@veil.test".to_owned(),
            password: SecretText::new("VaultAlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&totp_secret))),
        })
        .await
        .unwrap();
    let unlocked2 = desktop
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("VaultKeyPass!2026"),
            device_id: None,
        })
        .await
        .unwrap();
    assert!(unlocked2.vault_unlocked);
    let _ = desktop.logout().await.unwrap();
    assert!(!desktop.session_state().vault_unlocked);
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );

    // 9. Re-authenticate, unlock vault, verify window-close and app-exit reset vault_unlocked == false.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: "vault_alice@veil.test".to_owned(),
            password: SecretText::new("VaultAlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&totp_secret))),
        })
        .await
        .unwrap();
    assert!(
        desktop
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("VaultKeyPass!2026"),
                device_id: None,
            })
            .await
            .unwrap()
            .vault_unlocked
    );
    let _ = desktop.purge_all_for_window_close();
    assert!(!desktop.session_state().vault_unlocked);

    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: "vault_alice@veil.test".to_owned(),
            password: SecretText::new("VaultAlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&totp_secret))),
        })
        .await
        .unwrap();
    assert!(
        desktop
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new("VaultKeyPass!2026"),
                device_id: None,
            })
            .await
            .unwrap()
            .vault_unlocked
    );
    let _ = desktop.purge_all_for_app_exit();
    assert!(!desktop.session_state().vault_unlocked);
}

#[tokio::test]
async fn wave3_multi_tab_concurrent_mixed_documents_single_close_and_global_purge() {
    let h = DesktopTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("cli_w3_alice");
    let desktop_cfg = h.work_dir.path().join("desktop_w3_alice");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();

    let (user_id, totp_secret) = h
        .provision_user(
            &cli_cfg,
            "w3_alice@veil.test",
            "Wave3AlicePass!2026",
            "dev_w3_alice",
            "Wave3VaultPass!2026",
        )
        .await;
    fs::copy(
        cli_cfg.join("devices/dev_w3_alice.keystore.json"),
        desktop_cfg.join("devices/dev_w3_alice.keystore.json"),
    )
    .unwrap();

    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&totp_secret),
        "Wave3VaultPass!2026".to_owned(),
    ]);
    let ws_out = h
        .run_cli(
            &cli_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Wave3 Multi-Tab Room",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &user_id, "owner")
        .await;

    // Upload 3 heterogeneous documents: editable .docx, editable .md, and view-only .pdf.
    let docx_bytes = serialize_document_content(&EditableDocumentContent::Docx(DocxDocument {
        paragraphs: vec!["Initial Q4 Draft".to_owned()],
    }))
    .unwrap();
    let docx_path = h.work_dir.path().join("q4_draft.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();
    h.advance_totp_window();
    let mut enc1 = ScriptedSecretInput::from_stdin_lines([
        "Wave3VaultPass!2026".to_owned(),
        h.generate_totp_code(&totp_secret),
    ]);
    let docx_res = h
        .run_cli(
            &cli_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &docx_path.display().to_string(),
                "--virtual-path",
                "/Docs/Q4Draft.docx",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc1,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let md_path = h.work_dir.path().join("handbook.md");
    fs::write(&md_path, b"# Team Handbook\n\nInitial wiki body.").unwrap();
    h.advance_totp_window();
    let mut enc2 = ScriptedSecretInput::from_stdin_lines([
        "Wave3VaultPass!2026".to_owned(),
        h.generate_totp_code(&totp_secret),
    ]);
    let md_res = h
        .run_cli(
            &cli_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &md_path.display().to_string(),
                "--virtual-path",
                "/Wiki/Handbook.md",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc2,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let pdf_path = h.work_dir.path().join("board.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n").unwrap();
    h.advance_totp_window();
    let mut enc3 = ScriptedSecretInput::from_stdin_lines([
        "Wave3VaultPass!2026".to_owned(),
        h.generate_totp_code(&totp_secret),
    ]);
    let pdf_res = h
        .run_cli(
            &cli_cfg,
            &[
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                &pdf_path.display().to_string(),
                "--virtual-path",
                "/Board/Packet.pdf",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc3,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let desktop = h.desktop_state(&desktop_cfg, None, None);
    let editor = Arc::new(
        EditorRuntimeManager::new_with_sandbox_posture(desktop.sandbox_posture_manager()).unwrap(),
    );
    let _editor_hook = editor.attach_to_desktop_state(&desktop);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&desktop);
    let viewer = Arc::new(ViewerState::new());
    let _viewer_hook = attach_viewer_purge_hook(&desktop, &viewer);

    // Login + unlock vault once.
    h.advance_totp_window();
    let authed = desktop
        .login(LoginRequest {
            email: "w3_alice@veil.test".to_owned(),
            password: SecretText::new("Wave3AlicePass!2026"),
            totp_code: Some(SecretText::new(h.generate_totp_code(&totp_secret))),
        })
        .await
        .unwrap();
    let session_id = authed.session_id.unwrap();
    let unlocked = desktop
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("Wave3VaultPass!2026"),
            device_id: None,
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);

    // Open all 3 heterogeneous tabs concurrently (close_previous_editor_sessions: false).
    let open_docx = editor_io
        .open_editable_document(
            &desktop,
            &editor,
            EditorIoOpenRequest {
                workspace_id: workspace_id.clone(),
                resource_id: docx_res,
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_id = open_docx.document.document_session_id;

    let open_md = editor_io
        .open_editable_document(
            &desktop,
            &editor,
            EditorIoOpenRequest {
                workspace_id: workspace_id.clone(),
                resource_id: md_res,
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let md_id = open_md.document.document_session_id;

    let open_pdf_sess = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let pdf_id = open_pdf_sess.document_session_id;
    let pdf_wm = desktop
        .watermark_state()
        .build_document_watermark_spec(
            &desktop,
            veil_desktop::GetDocumentWatermarkSpecRequest {
                document_session_id: pdf_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(pdf_wm.document_session_id, pdf_id);
    let pdf_desc = open_view_only_descriptor_inner(
        &desktop,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: pdf_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    assert_eq!(pdf_desc.document_session_id, pdf_id);

    assert_eq!(desktop.open_document_session_count(), 3);
    assert_eq!(editor_io.active_channel_count(), 2);
    assert_eq!(editor.active_session_count(), 2);
    assert_eq!(viewer.active_session_count(), 1);

    // Apply unsaved edits to BOTH .docx and .md tabs in RAM.
    let docx_edited = editor
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: docx_id,
                operation: EditorEditOperation::AppendDocxParagraph {
                    text: "Unsaved Tab 1 paragraph".to_owned(),
                },
            },
        )
        .unwrap();
    assert!(docx_edited.dirty);

    let md_edited = editor
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: md_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Team Handbook\n\nUnsaved Tab 2 markdown edit.".to_owned(),
                },
            },
        )
        .unwrap();
    assert!(md_edited.dirty);

    // Switching/reading across all 3 tabs preserves unsaved edits & PDF payload.
    let parsed_md = wiki_parse_active_document_inner(
        &desktop,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: md_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    assert_eq!(parsed_md.display_title, "Team Handbook");
    let pdf_payload = fetch_view_only_payload_inner(
        &desktop,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: pdf_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    let pdf_body = tauri::ipc::IpcResponse::body(pdf_payload).unwrap();
    match pdf_body {
        tauri::ipc::InvokeResponseBody::Raw(bytes) => assert!(bytes.starts_with(b"%PDF-1.7")),
        tauri::ipc::InvokeResponseBody::Json(other) => {
            panic!("expected raw PDF payload, got JSON: {other}")
        }
    }

    // Close ONLY the .md tab: .md is purged, while .docx unsaved edits & .pdf viewer stay intact!
    let close_md = editor_io
        .close_document(
            &desktop,
            &editor,
            EditorIoCloseRequest {
                document_session_id: md_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(close_md.editor_session_closed);
    assert!(close_md.document_session_closed);
    assert_eq!(desktop.open_document_session_count(), 2);
    assert_eq!(editor_io.active_channel_count(), 1);
    assert_eq!(editor.active_session_count(), 1);
    assert_eq!(viewer.active_session_count(), 1);

    // Verify .docx unsaved edits are still intact in RAM!
    let docx_buf = editor
        .get_buffer_for_session(&desktop, docx_id, Some(session_id))
        .unwrap();
    assert!(docx_buf.dirty);
    match &docx_buf.content {
        EditableDocumentContent::Docx(doc) => {
            assert!(
                doc.paragraphs
                    .iter()
                    .any(|p| p == "Unsaved Tab 1 paragraph"),
                "closing sibling .md tab MUST preserve .docx unsaved edits"
            );
        }
        other => panic!("expected Docx content, got {other:?}"),
    }
    // Verify .pdf viewer is still readable!
    assert!(viewer.contains(pdf_id));
    assert!(
        fetch_view_only_payload_inner(
            &desktop,
            &viewer,
            &ViewOnlyDocumentRequest {
                document_session_id: pdf_id,
                expected_session_id: Some(session_id),
            },
        )
        .is_ok()
    );

    // Global purge_all_sessions() deterministically scrubs ALL remaining tabs + unlocked vault!
    let purge = desktop.purge_all_sessions();
    assert_eq!(purge.purged_document_sessions, 2);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(editor.active_session_count(), 0);
    assert_eq!(viewer.active_session_count(), 0);
    assert!(!desktop.session_state().vault_unlocked);
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Locked
    );
}

#[tokio::test]
async fn desktop_logout_revokes_via_refresh_token_after_access_expiry_and_reports_local_only_signout()
 {
    let harness = DesktopTestHarness::spawn().await;
    let alice_cfg = harness.work_dir.path().join("alice-logout-cfg");
    let email = "alice_desktop_logout@veil.test";
    let password = "AliceDesktopLogout!2026";
    let passphrase = "AliceDesktopKeystore!2026";

    let (_user_id, totp_secret) = harness
        .provision_user(&alice_cfg, email, password, "dev_logout_01", passphrase)
        .await;
    let desktop = Arc::new(harness.desktop_state(&alice_cfg, None, None));

    // 1. Authenticate, then advance clock past access_token_ttl_secs (3600s) while keeping
    //    refresh_token_ttl_secs (7200s) valid. Desktop logout must revoke remotely via refresh token.
    harness.advance_totp_window();
    let code1 = harness.generate_totp_code(&totp_secret);
    let logged_in = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(&code1)),
        })
        .await
        .unwrap();
    assert_eq!(logged_in.status, SessionLifecycleStatus::Authenticated);

    harness.clock.advance_secs(3601);
    let out1 = desktop.logout().await.unwrap();
    assert!(
        out1.session_revoked,
        "expired-access logout must revoke via refresh token"
    );
    assert!(out1.local_session_cleared);
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );

    // 2. Authenticate again, advance past BOTH access and refresh TTLs (> 7200s):
    //    local session is still cleared, and `session_revoked == false` reports local-only sign-out.
    harness.advance_totp_window();
    let code2 = harness.generate_totp_code(&totp_secret);
    let logged_in2 = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(&code2)),
        })
        .await
        .unwrap();
    assert_eq!(logged_in2.status, SessionLifecycleStatus::Authenticated);

    harness.clock.advance_secs(7201);
    let out2 = desktop.logout().await.unwrap();
    assert!(
        !out2.session_revoked,
        "expired refresh token cannot confirm remote revocation"
    );
    assert!(out2.local_session_cleared);
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Unauthenticated
    );
}

#[tokio::test]
async fn concurrent_login_vs_lock_logout_and_newer_login_never_resurrects_stale_session() {
    let harness = DesktopTestHarness::spawn().await;
    let alice_cfg = harness.work_dir.path().join("alice-race-cfg");
    let email = "alice_login_race@veil.test";
    let password = "AliceLoginRacePass!2026";
    let passphrase = "AliceLoginRaceVault!2026";

    let (_user_id, totp_secret) = harness
        .provision_user(&alice_cfg, email, password, "dev_race_01", passphrase)
        .await;
    let desktop = Arc::new(harness.desktop_state(&alice_cfg, None, None));

    // 1. In-flight login paused at /v1/auth/login while logout() runs concurrently ->
    //    must abort with SessionLocked, stay Unauthenticated, and never resurrect session.
    {
        let (arrived, release) = harness.gate.arm("/v1/auth/login");
        let desktop_bg = Arc::clone(&desktop);
        let login_task = tokio::spawn(async move {
            desktop_bg
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: None,
                })
                .await
        });

        arrived.notified().await;
        let _ = desktop.logout().await.unwrap();
        release.notify_one();

        let err = login_task.await.unwrap().unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(
            desktop.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );
    }

    // 2. Establish authenticated session, then pause a second login at /v1/auth/login
    //    while lock_session() fires -> session stays Locked and stale login fails closed.
    {
        harness.advance_totp_window();
        let code = harness.generate_totp_code(&totp_secret);
        let s = desktop
            .login(LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password),
                totp_code: Some(SecretText::new(&code)),
            })
            .await
            .unwrap();
        assert_eq!(s.status, SessionLifecycleStatus::Authenticated);

        let (arrived, release) = harness.gate.arm("/v1/auth/login");
        let desktop_bg = Arc::clone(&desktop);
        let login_task = tokio::spawn(async move {
            desktop_bg
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: None,
                })
                .await
        });

        arrived.notified().await;
        let lock_res = desktop.lock_session();
        assert_eq!(lock_res.status, SessionLifecycleStatus::Locked);
        release.notify_one();

        let err = login_task.await.unwrap().unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(
            desktop.session_state().status,
            SessionLifecycleStatus::Locked
        );
    }

    // 3. Two overlapping logins (older paused, newer completes) -> newer wins and stays intact;
    //    older fails closed without tearing down the newer session.
    {
        let (arrived, release) = harness.gate.arm("/v1/auth/login");
        let desktop_old = Arc::clone(&desktop);
        let old_login = tokio::spawn(async move {
            desktop_old
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: None,
                })
                .await
        });

        arrived.notified().await;
        harness.advance_totp_window();
        let newer_code = harness.generate_totp_code(&totp_secret);
        let newer_state = desktop
            .login(LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password),
                totp_code: Some(SecretText::new(&newer_code)),
            })
            .await
            .unwrap();
        assert_eq!(newer_state.status, SessionLifecycleStatus::Authenticated);
        let newer_sid = newer_state.session_id.unwrap();

        release.notify_one();
        let old_err = old_login.await.unwrap().unwrap_err();
        assert!(matches!(old_err, DesktopError::SessionLocked(_)));

        let after = desktop.session_state();
        assert_eq!(after.status, SessionLifecycleStatus::Authenticated);
        assert_eq!(after.session_id, Some(newer_sid));
    }

    // 4. In-flight login paused at /v1/auth/login while purge_all_for_app_exit() fires ->
    //    aborts with SessionLocked, stays Unauthenticated, and revokes stale remote session.
    {
        let logouts_before = harness
            .confirmed_logout_count
            .load(std::sync::atomic::Ordering::SeqCst);
        let (arrived, release) = harness.gate.arm("/v1/auth/login");
        let desktop_bg = Arc::clone(&desktop);
        let login_task = tokio::spawn(async move {
            desktop_bg
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: None,
                })
                .await
        });

        arrived.notified().await;
        let _ = desktop.purge_all_for_app_exit();
        release.notify_one();

        let err = login_task.await.unwrap().unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(
            desktop.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );
        assert!(
            harness
                .confirmed_logout_count
                .load(std::sync::atomic::Ordering::SeqCst)
                > logouts_before,
            "stale in-flight login aborted by app exit must revoke its remote server session"
        );
    }

    // 5. Inline TOTP login paused at /v1/auth/totp/verify while lock_session() fires ->
    //    aborts with SessionLocked, stays Unauthenticated, and revokes stale remote session.
    {
        let logouts_before = harness
            .confirmed_logout_count
            .load(std::sync::atomic::Ordering::SeqCst);
        harness.advance_totp_window();
        let totp_code = harness.generate_totp_code(&totp_secret);
        let (arrived, release) = harness.gate.arm("/v1/auth/totp/verify");
        let desktop_bg = Arc::clone(&desktop);
        let login_task = tokio::spawn(async move {
            desktop_bg
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: Some(SecretText::new(&totp_code)),
                })
                .await
        });

        arrived.notified().await;
        let _ = desktop.lock_session();
        release.notify_one();

        let err = login_task.await.unwrap().unwrap_err();
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_eq!(
            desktop.session_state().status,
            SessionLifecycleStatus::Unauthenticated
        );
        assert!(
            harness
                .confirmed_logout_count
                .load(std::sync::atomic::Ordering::SeqCst)
                > logouts_before,
            "stale inline-TOTP login must revoke its remote server session on abort"
        );
    }
}

#[test]
fn desktop_keystore_unlock_required_enforces_pinning_on_both_vault_and_ephemeral_paths() {
    use veil_crypto::memory::test_hooks::ScopedMemoryLockFailureGuard;

    const CHILD_ENV: &str = "VEIL_TEST_DESKTOP_KEYSTORE_LOCK_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let harness = DesktopTestHarness::spawn().await;
            let mut admin = harness.bootstrap_admin().await;
            let alice_cfg = harness.work_dir.path().join("alice-pin-cfg");
            let email = "alice_pinning@veil.test";
            let password = "AlicePinningPass!2026";
            let passphrase = "AlicePinningKeystore!2026";
            let device_id = "dev_pinning_01";

            let (alice_uid, totp_secret) = harness
                .provision_user(&alice_cfg, email, password, device_id, passphrase)
                .await;

            harness.advance_totp_window();
            let ws_code = harness.generate_totp_code(&totp_secret);
            let mut ws_stdin =
                ScriptedSecretInput::from_stdin_lines([ws_code, passphrase.to_owned()]);
            let ws_out = harness
                .run_cli(
                    &alice_cfg,
                    &[
                        "workspace",
                        "create",
                        "--name",
                        "Pinning Room",
                        "--totp-stdin",
                        "--passphrase-stdin",
                    ],
                    &mut ws_stdin,
                )
                .await;
            let ws_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
            harness
                .assign_role(&mut admin, &ws_id, &alice_uid, "owner")
                .await;

            // Upload one encrypted document so open_document_session exercises ephemeral unlock.
            let sample_path = harness.work_dir.path().join("pin_test.txt");
            fs::write(&sample_path, b"PINNED_DOC_PLAINTEXT").unwrap();
            harness.advance_totp_window();
            let up_code = harness.generate_totp_code(&totp_secret);
            let mut up_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), up_code]);
            let enc_out = harness
                .run_cli(
                    &alice_cfg,
                    &[
                        "encrypt",
                        "--workspace-id",
                        &ws_id,
                        "--input",
                        &sample_path.display().to_string(),
                        "--virtual-path",
                        "/Pin/Note.txt",
                        "--passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut up_in,
                )
                .await;
            let res_id = enc_out["resource_id"].as_str().unwrap().to_owned();

            // 1. Default strict Required policy: BOTH unlock_vault() AND ephemeral open_document_session()
            //    MUST fail closed with ipc_code == "memory_lock_failed" under OS pinning denial!
            let strict_desktop = harness.desktop_state(&alice_cfg, None, None);
            assert_eq!(
                strict_desktop.app_status().keystore_memory_lock_policy,
                "required"
            );
            harness.advance_totp_window();
            let c1 = harness.generate_totp_code(&totp_secret);
            strict_desktop
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: Some(SecretText::new(&c1)),
                })
                .await
                .unwrap();

            {
                let _deny = ScopedMemoryLockFailureGuard::fail_immediately();
                let vault_err = strict_desktop
                    .unlock_vault(UnlockVaultRequest {
                        device_id: Some(device_id.to_owned()),
                        passphrase: SecretText::new(passphrase),
                    })
                    .await
                    .unwrap_err();
                assert_eq!(vault_err.ipc_code(), "memory_lock_failed");
                assert!(!strict_desktop.session_state().vault_unlocked);
            }

            {
                let _deny = ScopedMemoryLockFailureGuard::fail_immediately();
                let doc_err = strict_desktop
                    .open_document_session(OpenDocumentSessionRequest {
                        workspace_id: ws_id.clone(),
                        resource_id: res_id.clone(),
                        device_id: Some(device_id.to_owned()),
                        passphrase: Some(SecretText::new(passphrase)),
                        read_only: false,
                        skip_edit_lease: false,
                    })
                    .await
                    .unwrap_err();
                assert_eq!(doc_err.ipc_code(), "memory_lock_failed");
                assert_eq!(strict_desktop.open_document_session_count(), 0);
            }

            // 2. Explicit BestEffort opt-in succeeds on BOTH paths even when OS pinning is denied.
            let best_effort_desktop = DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: harness.server_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: alice_cfg.clone(),
                    sync_root: Some(harness.sync_root.path().to_path_buf()),
                    storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                        sync_root: None,
                    },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::BestEffort,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                harness.cli_clock(),
            )
            .unwrap();
            assert_eq!(
                best_effort_desktop.app_status().keystore_memory_lock_policy,
                "best_effort"
            );
            harness.advance_totp_window();
            let c2 = harness.generate_totp_code(&totp_secret);
            best_effort_desktop
                .login(LoginRequest {
                    email: email.to_owned(),
                    password: SecretText::new(password),
                    totp_code: Some(SecretText::new(&c2)),
                })
                .await
                .unwrap();

            {
                let _deny = ScopedMemoryLockFailureGuard::fail_immediately();
                let opened = best_effort_desktop
                    .open_document_session(OpenDocumentSessionRequest {
                        workspace_id: ws_id.clone(),
                        resource_id: res_id.clone(),
                        device_id: Some(device_id.to_owned()),
                        passphrase: Some(SecretText::new(passphrase)),
                        read_only: false,
                        skip_edit_lease: false,
                    })
                    .await
                    .unwrap();
                assert_eq!(opened.resource_id, res_id);

                let unlocked = best_effort_desktop
                    .unlock_vault(UnlockVaultRequest {
                        device_id: Some(device_id.to_owned()),
                        passphrase: SecretText::new(passphrase),
                    })
                    .await
                    .unwrap();
                assert!(unlocked.vault_unlocked);
            }
        });
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let status = std::process::Command::new(exe)
        .env(CHILD_ENV, "1")
        .arg("--exact")
        .arg("desktop_keystore_unlock_required_enforces_pinning_on_both_vault_and_ephemeral_paths")
        .arg("--nocapture")
        .status()
        .unwrap();
    assert!(
        status.success(),
        "isolated desktop keystore memory-lock child test failed: {status}"
    );
}
