//! End-to-end integration tests for OS Display-Capture & Screen-Sharing
//! Protection in `veil-desktop` (HLR §6, §7; Stories `#46`, `#47`).
//!
//! Verifies:
//! - Default `MonitorOnly` (`WDA_MONITOR` / `NSWindowSharingNone`) config and
//!   fail-closed rejection of `allow_capture` via env or struct config.
//! - `PlatformAdaptive` vs `StrictFailClosed` enforcement matrix across Windows,
//!   macOS, and Linux hosts.
//! - Multi-event window lifecycle re-application (`window_created` ->
//!   `window_focused` -> `window_moved` -> `window_resized` ->
//!   `scale_factor_changed`), live `query` verification, and `Destroyed`
//!   unregistration fail-closed behavior.
//! - Real `veil-server` + `DesktopAppState` + `ViewerState` +
//!   `EditorRuntimeManager` + `EditorIoService` + `DisplayProtectionManager`
//!   gating across `open_document_session`, `open_view_only_descriptor_inner`,
//!   `fetch_view_only_payload_inner`, `editor.open_session`, and
//!   `editor_io.open_editable_document`.
//! - Mid-session display-protection degradation immediately purges active
//!   decrypted document sessions and blocks all sensitive document paths with
//!   `DesktopError::SecurityPolicyViolation` (`security_policy_violation`) until
//!   protection is re-verified.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::ffi::OsString;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tauri::ipc::{InvokeResponseBody, IpcResponse as _};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore, run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    BrowseWorkspaceRequest, ChannelSyncEventSink, DesktopAppState, DesktopError,
    DesktopRuntimeConfig, DisplayProtectionConfig, DisplayProtectionEnforcement,
    DisplayProtectionManager, DisplayProtectionSnapshotDto, EditorApplyEditRequest,
    EditorEditOperation, EditorIoOpenRequest, EditorIoService, EditorOpenSessionRequest,
    EditorRuntimeManager, EditorSaveDocumentRequest, GetDocumentWatermarkSpecRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OpenDocumentSessionRequest, VerifyTotpRequest,
    ViewOnlyDocumentRequest, ViewerState, WatermarkState, WorkspaceSyncEventSink,
    WorkspaceSyncManager, attach_viewer_purge_hook, fetch_view_only_payload_inner,
    open_view_only_descriptor_inner, validate_embedded_security_configs,
};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureBehavior,
    MockDisplayCaptureProtector, NativeDisplayCaptureProtector,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken, WorkspaceId,
    WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "veil-display-protection-it-bootstrap-2026";

const SAMPLE_PDF_BYTES: &[u8] = concat!(
    "%PDF-1.7\n",
    "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
    "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
    "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n",
    "trailer << /Root 1 0 R >>\n",
    "%%EOF\n"
)
.as_bytes();

const SAMPLE_TXT_BYTES: &[u8] = b"Confidential Board Memo - Protected Display Content\n";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct DisplayProtectionHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl DisplayProtectionHarness {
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
        config.totp_max_attempts = 20;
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

        let router = build_router(state);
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
            "display-prot-it".to_owned(),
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

    #[allow(clippy::too_many_arguments)]
    async fn encrypt_fixture(
        &self,
        cli_cfg: &Path,
        totp_secret: &str,
        passphrase: &str,
        workspace_id: &str,
        local_name: &str,
        virtual_path: &str,
        mime_type: Option<&str>,
        bytes: &[u8],
    ) -> String {
        let local_path = self.work_dir.path().join(local_name);
        fs::write(&local_path, bytes).unwrap();

        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), code]);

        let local_str = local_path.display().to_string();
        let mut args = vec![
            "encrypt",
            "--workspace-id",
            workspace_id,
            "--input",
            &local_str,
            "--virtual-path",
            virtual_path,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if let Some(mime) = mime_type {
            args.push("--mime-type");
            args.push(mime);
        }
        let out = self.run_cli(cli_cfg, &args, &mut input).await;
        out["resource_id"].as_str().unwrap().to_owned()
    }
}

/// Deterministic `StorageBackend` wrapper that pauses `get_blob()` or
/// `watch_sync_state()` at an async rendezvous gate so tests can deterministically
/// inject mid-`.await` display-protection failures and purges.
type PauseGate = (Arc<Notify>, Arc<Notify>);
type WatchSyncGate = (PauseGate, Option<StorageError>);

struct PausingStorageBackend {
    inner: Arc<dyn StorageBackend>,
    get_blob_gate: Arc<AsyncMutex<Option<PauseGate>>>,
    watch_sync_gate: Arc<AsyncMutex<Option<WatchSyncGate>>>,
}

impl PausingStorageBackend {
    fn new(inner: Arc<dyn StorageBackend>) -> Self {
        Self {
            inner,
            get_blob_gate: Arc::new(AsyncMutex::new(None)),
            watch_sync_gate: Arc::new(AsyncMutex::new(None)),
        }
    }

    async fn arm_next_get_blob(&self) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *self.get_blob_gate.lock().await = Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    async fn arm_next_watch_sync_state(
        &self,
        injected_error: Option<StorageError>,
    ) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *self.watch_sync_gate.lock().await =
            Some(((Arc::clone(&entered), Arc::clone(&release)), injected_error));
        (entered, release)
    }
}

impl StorageBackend for PausingStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.unmount_workspace(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<WorkspaceId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        Box::pin(async move {
            let pending = self.get_blob_gate.lock().await.take();
            if let Some((entered, release)) = pending {
                entered.notify_one();
                release.notified().await;
            }
            self.inner.get_blob(address).await
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        self.inner.put_blob_atomic(address, stream, condition)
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
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let pending = self.watch_sync_gate.lock().await.take();
            if let Some(((entered, release), injected_err)) = pending {
                entered.notify_one();
                release.notified().await;
                if let Some(err) = injected_err {
                    return Err(err);
                }
            }
            self.inner.watch_sync_state(workspace_id).await
        })
    }
}

#[test]
fn config_parsing_normalization_and_not_unicode_rejection() {
    let default_cfg = DisplayProtectionConfig::default();
    assert_eq!(default_cfg.mode, DisplayCaptureMode::MonitorOnly);
    assert_eq!(
        default_cfg.enforcement,
        DisplayProtectionEnforcement::PlatformAdaptive
    );
    default_cfg.validate().expect("default config is valid");

    let custom =
        DisplayProtectionConfig::from_env_values(Some("exclude_from_capture"), Some("strict"))
            .expect("valid custom env values");
    assert_eq!(custom.mode, DisplayCaptureMode::ExcludeFromCapture);
    assert_eq!(
        custom.enforcement,
        DisplayProtectionEnforcement::StrictFailClosed
    );

    let alias_monitor =
        DisplayProtectionConfig::from_env_values(Some("WDA_MONITOR"), Some("platform_adaptive"))
            .expect("alias WDA_MONITOR");
    assert_eq!(alias_monitor.mode, DisplayCaptureMode::MonitorOnly);

    for forbidden in ["allow_capture", "WDA_NONE", "none", "off", "disabled"] {
        let err = DisplayProtectionConfig::from_env_values(Some(forbidden), None)
            .expect_err("disabling display capture protection must fail closed");
        assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));
        assert_eq!(err.ipc_code(), "security_policy_violation");
    }

    let direct_allow = DisplayProtectionConfig {
        mode: DisplayCaptureMode::AllowCapture,
        ..DisplayProtectionConfig::default()
    };
    let err = DisplayProtectionManager::with_protector(
        direct_allow,
        Arc::new(MockDisplayCaptureProtector::new_verified()),
    )
    .expect_err("AllowCapture config must be rejected");
    assert!(matches!(err, DesktopError::SecurityPolicyViolation(_)));

    let bad_mode = DisplayProtectionConfig::from_env_values(Some("bogus_mode"), None)
        .expect_err("unknown mode string rejected");
    assert!(matches!(bad_mode, DesktopError::Config(_)));

    let bad_enforcement = DisplayProtectionConfig::from_env_values(None, Some("permissive"))
        .expect_err("unknown enforcement string rejected");
    assert!(matches!(bad_enforcement, DesktopError::Config(_)));

    // Non-UTF-8 environment variables MUST fail closed with DesktopError::Config!
    let bad_mode_utf8 = DisplayProtectionConfig::from_env_results(
        Err(std::env::VarError::NotUnicode(OsString::from("bad"))),
        Err(std::env::VarError::NotPresent),
    )
    .expect_err("non-UTF-8 mode env must fail closed");
    assert!(matches!(bad_mode_utf8, DesktopError::Config(_)));

    let bad_enf_utf8 = DisplayProtectionConfig::from_env_results(
        Err(std::env::VarError::NotPresent),
        Err(std::env::VarError::NotUnicode(OsString::from("bad"))),
    )
    .expect_err("non-UTF-8 enforcement env must fail closed");
    assert!(matches!(bad_enf_utf8, DesktopError::Config(_)));

    // Case / whitespace normalization on host_platform MUST enforce native fail-closed policy!
    for raw_platform in [
        "Windows",
        "WINDOWS",
        " windows ",
        "macOS",
        "MACOS",
        " macos\t",
    ] {
        let cfg = DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: raw_platform.to_owned(),
        };
        assert!(
            cfg.requires_native_protection(),
            "{raw_platform:?} must require native protection"
        );
        let mock = Arc::new(MockDisplayCaptureProtector::new_unsupported(raw_platform));
        let mgr = DisplayProtectionManager::with_protector(cfg, mock).unwrap();
        assert!(matches!(
            mgr.config().host_platform.as_str(),
            "windows" | "macos"
        ));
        assert!(matches!(
            mgr.ensure_sensitive_document_access_allowed(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            mgr.protect_synthetic("main", "win32", "window_created", Ok(())),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    // NativeDisplayCaptureProtector rejects synthetic test calls fail-closed.
    let native_mgr = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "windows".to_owned(),
        },
        Arc::new(NativeDisplayCaptureProtector),
    )
    .unwrap();
    assert!(matches!(
        native_mgr.protect_synthetic("main", "win32", "window_created", Ok(())),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
}

#[test]
fn platform_adaptive_vs_strict_fail_closed_matrix_and_tauri_error_persistence() {
    // 1. Windows & macOS PlatformAdaptive: fails closed on empty, unsupported, unprotected,
    //    unverified, or Tauri error (and preserves Tauri error across query!).
    for platform in ["windows", "macos"] {
        let mock = Arc::new(MockDisplayCaptureProtector::new_unsupported(platform));
        let cfg = DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: platform.to_owned(),
        };
        assert!(cfg.requires_native_protection());
        let mgr = DisplayProtectionManager::with_protector(cfg, mock.clone()).unwrap();

        // Zero windows registered -> denied.
        let empty_err = mgr
            .ensure_sensitive_document_access_allowed()
            .expect_err("zero protected windows must fail closed on native OS");
        assert!(matches!(
            empty_err,
            DesktopError::SecurityPolicyViolation(_)
        ));

        let handle_kind = if platform == "windows" {
            "win32"
        } else {
            "appkit"
        };

        // UnsupportedOnPlatform on Windows/macOS -> denied.
        let unsup_err = mgr
            .protect_synthetic("main", handle_kind, "window_created", Ok(()))
            .expect_err("UnsupportedOnPlatform must fail closed on Windows/macOS");
        assert!(matches!(
            unsup_err,
            DesktopError::SecurityPolicyViolation(_)
        ));
        assert!(!mgr.snapshot().sensitive_documents_allowed);

        // Unverified readback -> denied.
        mock.set_default_behavior(MockDisplayCaptureBehavior::UnverifiedReadback);
        let unverified_err = mgr
            .protect_synthetic("main", handle_kind, "window_focused", Ok(()))
            .expect_err("unverified readback must fail closed");
        assert!(matches!(
            unverified_err,
            DesktopError::SecurityPolicyViolation(_)
        ));
        assert!(!mgr.snapshot().sensitive_documents_allowed);

        // Tauri set_content_protected failure -> denied even when mock apply verified.
        mock.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
        let tauri_err = mgr
            .protect_synthetic(
                "main",
                handle_kind,
                "window_focused",
                Err("set_content_protected failed".to_owned()),
            )
            .expect_err("Tauri defense-in-depth failure must fail closed on Windows/macOS");
        assert!(matches!(
            tauri_err,
            DesktopError::SecurityPolicyViolation(_)
        ));

        // REGRESSION: verify_synthetic_query MUST NOT clear an unresolved Tauri failure!
        let query_still_failed = mgr
            .verify_synthetic_query("main", handle_kind, "periodic_audit")
            .expect_err("query must preserve unresolved Tauri set_content_protected failure");
        assert!(matches!(
            query_still_failed,
            DesktopError::SecurityPolicyViolation(ref msg) if msg.contains("Tauri content protection")
        ));
        assert!(
            mgr.ensure_sensitive_document_access_allowed().is_err(),
            "gate must stay fail-closed until Tauri set_content_protected succeeds"
        );

        // Verified protection with Ok(()) clears unresolved Tauri error -> allowed!
        let ok_record = mgr
            .protect_synthetic("main", handle_kind, "window_focused", Ok(()))
            .expect("verified protection allowed");
        assert!(ok_record.compliant);
        mgr.ensure_sensitive_document_access_allowed()
            .expect("access permitted after verified apply");
        assert!(mgr.snapshot().sensitive_documents_allowed);
    }

    // 2. Linux PlatformAdaptive: tolerates UnsupportedOnPlatform, still fails closed on explicit error/Unprotected.
    let linux_mock = Arc::new(MockDisplayCaptureProtector::new_unsupported("linux"));
    let linux_adaptive = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "linux".to_owned(),
        },
        linux_mock.clone(),
    )
    .unwrap();
    linux_adaptive
        .ensure_sensitive_document_access_allowed()
        .expect("Linux PlatformAdaptive allows before window registration");
    let linux_rec = linux_adaptive
        .protect_synthetic("main", "xlib", "window_created", Ok(()))
        .expect("Linux PlatformAdaptive tolerates UnsupportedOnPlatform");
    assert!(linux_rec.compliant);
    linux_adaptive
        .ensure_sensitive_document_access_allowed()
        .expect("Linux PlatformAdaptive permits access");

    // Explicit Unprotected status fails closed even on Linux PlatformAdaptive!
    linux_mock.set_default_behavior(MockDisplayCaptureBehavior::AlwaysStatus(
        DisplayCaptureStatus::Unprotected,
    ));
    let unprot_err = linux_adaptive
        .protect_synthetic("main", "xlib", "window_focused", Ok(()))
        .expect_err("explicit Unprotected must fail closed even on Linux PlatformAdaptive");
    assert!(matches!(
        unprot_err,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert!(!linux_adaptive.snapshot().sensitive_documents_allowed);

    // 3. Linux StrictFailClosed: rejects zero windows and UnsupportedOnPlatform!
    let strict_mock = Arc::new(MockDisplayCaptureProtector::new_unsupported("linux"));
    let linux_strict = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::StrictFailClosed,
            host_platform: "linux".to_owned(),
        },
        strict_mock.clone(),
    )
    .unwrap();
    assert!(linux_strict.config().requires_native_protection());
    assert!(matches!(
        linux_strict.ensure_sensitive_document_access_allowed(),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        linux_strict.protect_synthetic("main", "xlib", "window_created", Ok(())),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    strict_mock.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
    linux_strict
        .protect_synthetic("main", "xlib", "ipc_verify", Ok(()))
        .expect("StrictFailClosed allows once verified readback succeeds");
    linux_strict
        .ensure_sensitive_document_access_allowed()
        .expect("StrictFailClosed allows access");
}

#[test]
fn windows_mode_drift_detection_and_geometry_query_first_non_thrashing() {
    // Windows configured for MonitorOnly must detect drift to ExcludeFromCapture on query,
    // and query-first geometry events must avoid redundant `apply` when already compliant.
    let mock = Arc::new(MockDisplayCaptureProtector::new_verified());
    let win_mgr = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "windows".to_owned(),
        },
        mock.clone(),
    )
    .unwrap();

    win_mgr
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .expect("initial apply succeeds");
    assert_eq!(mock.apply_count(), 1);
    assert_eq!(mock.query_count(), 0);

    // High-frequency Moved/Resized events use lightweight query without calling apply!
    for trigger in ["window_moved", "window_resized", "window_moved"] {
        let (rec, transitioned) = win_mgr
            .reverify_synthetic_on_geometry_event("main", "win32", trigger, Ok(()))
            .expect("compliant geometry query succeeds without apply");
        assert!(rec.compliant);
        assert_eq!(rec.last_trigger, trigger);
        assert!(
            !transitioned,
            "compliant geometry event must not emit redundant IPC transition"
        );
    }
    assert_eq!(
        mock.apply_count(),
        1,
        "geometry events must not re-invoke apply while query stays compliant"
    );
    assert_eq!(mock.query_count(), 3);

    // Windows mode drift: MonitorOnly configured, query observes ExcludeFromCapture -> FAIL CLOSED!
    mock.queue_query_result(Ok(DisplayCaptureStatus::Protected {
        mode: DisplayCaptureMode::ExcludeFromCapture,
        verified_readback: true,
    }));
    let drift_err = win_mgr
        .verify_synthetic_query("main", "win32", "periodic_audit")
        .expect_err("Windows MonitorOnly must detect drift to ExcludeFromCapture");
    assert!(matches!(
        drift_err,
        DesktopError::SecurityPolicyViolation(ref msg) if msg.contains("drifted")
    ));
    assert!(win_mgr.ensure_sensitive_document_access_allowed().is_err());

    // Restore compliant state, then verify geometry event automatically falls back to `apply`
    // when live query observes drift (`ExcludeFromCapture` or `Unprotected`).
    win_mgr
        .protect_synthetic("main", "win32", "window_focused", Ok(()))
        .expect("re-apply restores MonitorOnly");
    let apply_before_drift = mock.apply_count();
    mock.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    let (recovered, _changed) = win_mgr
        .reverify_synthetic_on_geometry_event("main", "win32", "window_moved", Ok(()))
        .expect("geometry event automatically re-applies protection on drift");
    assert!(recovered.compliant);
    assert_eq!(
        mock.apply_count(),
        apply_before_drift + 1,
        "geometry drift must trigger full apply fallback"
    );

    // On macOS, MonitorOnly and ExcludeFromCapture both map to NSWindowSharingNone,
    // so observing ExcludeFromCapture on query while configured for MonitorOnly remains compliant!
    let mac_mock = Arc::new(MockDisplayCaptureProtector::new_verified());
    let mac_mgr = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "macos".to_owned(),
        },
        mac_mock.clone(),
    )
    .unwrap();
    mac_mgr
        .protect_synthetic("main", "appkit", "window_created", Ok(()))
        .expect("macOS initial apply");
    mac_mock.queue_query_result(Ok(DisplayCaptureStatus::Protected {
        mode: DisplayCaptureMode::ExcludeFromCapture,
        verified_readback: true,
    }));
    let (mac_rec, mac_transitioned) = mac_mgr
        .reverify_synthetic_on_geometry_event("main", "appkit", "window_moved", Ok(()))
        .expect(
            "macOS NSWindowSharingNone equivalence holds across MonitorOnly/ExcludeFromCapture",
        );
    assert!(mac_rec.compliant);
    assert!(!mac_transitioned);
    assert_eq!(mac_mock.apply_count(), 1);
    assert_eq!(
        mac_rec.status,
        Some(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }),
        "macOS geometry query must preserve MonitorOnly status across NSWindowSharingNone equivalence"
    );

    // On Linux PlatformAdaptive, geometry query accurately reflects status transitions
    // (e.g., Protected -> UnsupportedOnPlatform) without triggering spurious apply.
    let linux_mock = Arc::new(MockDisplayCaptureProtector::new_verified());
    let linux_mgr = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "linux".to_owned(),
        },
        linux_mock.clone(),
    )
    .unwrap();
    linux_mgr
        .protect_synthetic("main", "wayland", "window_created", Ok(()))
        .expect("Linux initial apply");
    linux_mock.queue_query_result(Ok(DisplayCaptureStatus::UnsupportedOnPlatform {
        platform: "linux".to_owned(),
    }));
    let (linux_rec, linux_transitioned) = linux_mgr
        .reverify_synthetic_on_geometry_event("main", "wayland", "window_moved", Ok(()))
        .expect("Linux PlatformAdaptive geometry query remains compliant");
    assert!(linux_rec.compliant);
    assert!(!linux_transitioned);
    assert!(matches!(
        linux_rec.status,
        Some(DisplayCaptureStatus::UnsupportedOnPlatform { .. })
    ));
}

#[test]
fn destroyed_window_ghost_record_never_wedges_healthy_windows() {
    let mock = Arc::new(MockDisplayCaptureProtector::new_verified());
    let mgr = DisplayProtectionManager::with_protector(
        DisplayProtectionConfig {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "macos".to_owned(),
        },
        mock.clone(),
    )
    .unwrap();

    // Register two healthy windows.
    mgr.protect_synthetic("main", "appkit", "window_created", Ok(()))
        .expect("main created");
    mgr.protect_synthetic("secondary", "appkit", "window_created", Ok(()))
        .expect("secondary created");
    mgr.ensure_sensitive_document_access_allowed()
        .expect("both windows healthy");
    let epoch_before_destroy = mgr.failure_epoch();

    // Destroy secondary window.
    mgr.unregister_window("secondary");
    assert!(
        mgr.failure_epoch() > epoch_before_destroy,
        "unregister_window must bump failure_epoch"
    );

    // Late IPC verification failure, late lifecycle protect, and late query for destroyed
    // "secondary" MUST NOT resurrect "secondary" into `windows` or wedge healthy "main"!
    let late_fail = mgr
        .record_verification_failure("secondary", "ipc_verify", "timed out")
        .expect("lock not poisoned");
    assert!(
        late_fail.is_none(),
        "late failure for destroyed window must be ignored"
    );
    assert!(
        mgr.protect_synthetic("secondary", "appkit", "window_focused", Ok(()))
            .is_err()
    );
    assert!(
        mgr.verify_synthetic_query("secondary", "appkit", "ipc_verify")
            .is_err()
    );

    let snap = mgr.snapshot();
    assert!(
        snap.sensitive_documents_allowed,
        "healthy `main` must remain allowed after late failures on destroyed `secondary`"
    );
    assert_eq!(snap.windows.len(), 1);
    assert_eq!(snap.windows[0].window_label, "main");
    mgr.ensure_sensitive_document_access_allowed()
        .expect("healthy main remains compliant");

    // Re-creating a fresh window with label "secondary" via "window_created" succeeds cleanly!
    let recreated = mgr
        .protect_synthetic("secondary", "appkit", "window_created", Ok(()))
        .expect("re-creating secondary via window_created clears destroyed flag");
    assert!(recreated.compliant);
    assert_eq!(mgr.snapshot().windows.len(), 2);

    // Snapshot JSON round-trip check.
    let snap = mgr.snapshot();
    let snap_json = serde_json::to_string(&snap).expect("serialize snapshot");
    let snap_parsed: DisplayProtectionSnapshotDto =
        serde_json::from_str(&snap_json).expect("deserialize snapshot");
    assert_eq!(snap_parsed, snap);

    // Destroying ALL remaining windows returns native hosts to fail-closed!
    mgr.unregister_window("secondary");
    mgr.unregister_window("main");
    assert!(matches!(
        mgr.ensure_sensitive_document_access_allowed(),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(!mgr.snapshot().sensitive_documents_allowed);
}

#[tokio::test]
async fn end_to_end_verified_protection_allows_and_faults_fail_closed_across_all_paths() {
    validate_embedded_security_configs().expect("embedded CSP & capabilities remain hardened");

    let harness = DisplayProtectionHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cli_cfg = tempfile::tempdir().unwrap();
    let alice_email = "alice@veil.test";
    let alice_password = "AliceStrongPassword!2026";
    let alice_device = "dev-alice-dlp";
    let alice_passphrase = "alice-keystore-passphrase";

    let (alice_uid, alice_totp) = harness
        .provision_user(
            alice_cli_cfg.path(),
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = harness
        .run_cli(
            alice_cli_cfg.path(),
            &[
                "workspace",
                "create",
                "--name",
                "Display Protection Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;

    let pdf_resource_id = harness
        .encrypt_fixture(
            alice_cli_cfg.path(),
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "memo.pdf",
            "/Board/Memo.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;

    let txt_resource_id = harness
        .encrypt_fixture(
            alice_cli_cfg.path(),
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "notes.txt",
            "/Board/Notes.txt",
            Some("text/plain"),
            SAMPLE_TXT_BYTES,
        )
        .await;

    // Spin up real DesktopAppState + ViewerState + EditorRuntimeManager + EditorIoService + WatermarkState.
    let desktop_cfg = DesktopRuntimeConfig {
        server_url: harness.server_url.clone(),
        nextcloud_url: "http://127.0.0.1:8088".to_owned(),
        config_dir: alice_cli_cfg.path().to_path_buf(),
        sync_root: Some(harness.sync_root.path().to_path_buf()),
        storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal { sync_root: None },
        sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
        keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
        pinned_capability_key_fingerprint: None,
        kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
        require_blob_commitments: false,
    };
    let state = Arc::new(DesktopAppState::with_clock(desktop_cfg, harness.cli_clock()).unwrap());
    let viewer = Arc::new(ViewerState::new());
    let _viewer_hook = attach_viewer_purge_hook(&state, &viewer);
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _editor_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _editor_io_hook = editor_io.attach_to_desktop_state(&state);
    let watermark = Arc::new(WatermarkState::new());

    // Attach Windows-configured DisplayProtectionManager backed by injectable mock protector.
    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let display_protection = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "windows".to_owned(),
            },
            mock_protector.clone(),
        )
        .unwrap(),
    );
    state.attach_display_protection(Arc::clone(&display_protection));
    assert!(state.display_protection_manager().is_some());

    // Authenticate desktop session (login + TOTP).
    let login_dto = state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: None,
        })
        .await
        .expect("desktop login");
    assert_eq!(login_dto.active_device_id.as_deref(), Some(alice_device));

    harness.advance_totp_window();
    let totp_code = harness.generate_totp_code(&alice_totp);
    let session_dto = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp_code),
        })
        .await
        .expect("desktop totp verify");
    let expected_session_id = session_dto.session_id.expect("authenticated session_id");

    // 1. BEFORE window creation/protection: list_workspace_entries, open_document_session,
    //    AND editor_io MUST all fail closed!
    assert!(matches!(
        state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: workspace_id.clone(),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
            })
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    let pre_open_err = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_resource_id.clone(),
            passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            device_id: Some(alice_device.to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect_err("open_document_session must fail closed before window is protected");
    assert!(matches!(
        pre_open_err,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(pre_open_err.ipc_code(), "security_policy_violation");

    let pre_editor_io_err = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: workspace_id.clone(),
                resource_id: txt_resource_id.clone(),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(expected_session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .expect_err("editor_io_open_document must fail closed before window is protected");
    assert!(matches!(
        pre_editor_io_err,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(state.open_document_session_count(), 0);

    // 2. Apply verified display-capture protection on window creation (WDA_MONITOR).
    let protected = display_protection
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .expect("window_created display protection succeeds");
    assert!(protected.compliant);
    assert_eq!(
        protected.status,
        Some(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        })
    );

    // 3. With verified protection active: workspace listing, open_document_session, viewer,
    //    watermark, editor, and editor_io ALL succeed.
    let entries = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: workspace_id.clone(),
            passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            device_id: Some(alice_device.to_owned()),
        })
        .await
        .expect("list_workspace_entries succeeds when display protection is verified");
    assert_eq!(entries.entries.len(), 2);

    let pdf_doc = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_resource_id.clone(),
            passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            device_id: Some(alice_device.to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("open PDF document succeeds when display protection is verified");

    let descriptor = open_view_only_descriptor_inner(
        &state,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: pdf_doc.document_session_id,
            expected_session_id: Some(expected_session_id),
        },
    )
    .expect("view-only descriptor succeeds");
    assert_eq!(descriptor.document_session_id, pdf_doc.document_session_id);
    assert_eq!(viewer.active_session_count(), 1);

    let payload_resp = fetch_view_only_payload_inner(
        &state,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: pdf_doc.document_session_id,
            expected_session_id: Some(expected_session_id),
        },
    )
    .expect("view-only binary payload fetch succeeds");
    match payload_resp.body().expect("raw IPC response body") {
        InvokeResponseBody::Raw(bytes) => assert_eq!(bytes.as_slice(), SAMPLE_PDF_BYTES),
        InvokeResponseBody::Json(_) => {
            panic!("expected InvokeResponseBody::Raw for viewer payload")
        }
    }

    let wm_spec = watermark
        .build_document_watermark_spec(
            &state,
            GetDocumentWatermarkSpecRequest {
                document_session_id: pdf_doc.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .expect("watermark spec succeeds when display protection is verified");
    assert_eq!(wm_spec.document_session_id, pdf_doc.document_session_id);

    let editor_io_open = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: workspace_id.clone(),
                resource_id: txt_resource_id.clone(),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(expected_session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .expect("editor_io.open_editable_document succeeds when display protection is verified");
    let editable_doc_id = editor_io_open.document.document_session_id;
    assert_eq!(editor_io_open.document.workspace_id, workspace_id);
    assert!(state.open_document_session_count() >= 2);

    // 4. REGRESSION (High #1 / C2-2): Degrade DisplayProtectionManager WITHOUT calling purge yet!
    //    Active editor read/edit/snapshot/save, watermark, and workspace listing MUST ALL fail
    //    closed immediately with DesktopError::SecurityPolicyViolation!
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(matches!(
        display_protection.verify_synthetic_query("main", "win32", "periodic_audit"),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    assert!(matches!(
        editor.get_buffer(&state, editable_doc_id),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        editor.apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: editable_doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Should Never Apply On Unprotected Display\n".to_owned(),
                },
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        editor.snapshot_plaintext_bytes_with_revision(
            &state,
            editable_doc_id,
            Some(expected_session_id),
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        editor_io
            .save_document(
                &state,
                &editor,
                EditorSaveDocumentRequest {
                    document_session_id: editable_doc_id,
                    passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                    device_id: Some(alice_device.to_owned()),
                    expected_session_id: Some(expected_session_id),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        watermark
            .build_document_watermark_spec(
                &state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: pdf_doc.document_session_id,
                    force_refresh: false,
                },
            )
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: workspace_id.clone(),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
            })
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 5. Simulate mid-session OS failure on focus restoration + purge.
    //    REGRESSION (M-2 / C2-4): ViewerState MUST also drop to 0 active sessions!
    mock_protector.set_default_behavior(MockDisplayCaptureBehavior::Fail(
        "SetWindowDisplayAffinity(0x1) failed: ERROR_ACCESS_DENIED".to_owned(),
    ));
    let focus_err = display_protection
        .protect_synthetic("main", "win32", "window_focused", Ok(()))
        .expect_err("focus re-verification failure must fail closed");
    assert!(matches!(
        focus_err,
        DesktopError::SecurityPolicyViolation(_)
    ));

    assert_eq!(viewer.active_session_count(), 1);
    let purge_summary = state.purge_documents_for_display_protection_loss();
    assert!(purge_summary.purged_document_sessions >= 2);
    assert!(purge_summary.purged_secret_targets >= 5);
    assert_eq!(state.open_document_session_count(), 0);
    assert_eq!(
        viewer.active_session_count(),
        0,
        "ViewerState must be cleared immediately on purge_documents_for_display_protection_loss"
    );
    // User remains authenticated (not logged out), only active documents/viewer were purged.
    assert_eq!(
        state
            .authenticated_session_id()
            .expect("session stays authenticated"),
        expected_session_id
    );

    // Every sensitive document path MUST remain fail-closed!
    assert!(matches!(
        open_view_only_descriptor_inner(
            &state,
            &viewer,
            &ViewOnlyDocumentRequest {
                document_session_id: pdf_doc.document_session_id,
                expected_session_id: Some(expected_session_id),
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        fetch_view_only_payload_inner(
            &state,
            &viewer,
            &ViewOnlyDocumentRequest {
                document_session_id: pdf_doc.document_session_id,
                expected_session_id: Some(expected_session_id),
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        editor.open_session(
            &state,
            EditorOpenSessionRequest {
                document_session_id: editable_doc_id,
                expected_session_id: Some(expected_session_id),
                read_only: false,
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 6. Restore verified protection -> sensitive document access recovers cleanly!
    mock_protector.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
    let recovered = display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("re-verification restores compliant state");
    assert!(recovered.compliant);

    let reopened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id: pdf_resource_id,
            passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            device_id: Some(alice_device.to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("open_document_session recovers after verified display protection");
    let reopened_payload = fetch_view_only_payload_inner(
        &state,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: reopened.document_session_id,
            expected_session_id: Some(expected_session_id),
        },
    )
    .expect("viewer payload fetch recovers after verified display protection");
    match reopened_payload.body().expect("raw IPC response body") {
        InvokeResponseBody::Raw(bytes) => assert_eq!(bytes.as_slice(), SAMPLE_PDF_BYTES),
        InvokeResponseBody::Json(_) => panic!("expected InvokeResponseBody::Raw"),
    }
}

#[tokio::test]
async fn open_document_session_closes_async_toctou_across_await_on_failure_and_purge_refresh() {
    let harness = DisplayProtectionHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cli_cfg = tempfile::tempdir().unwrap();
    let alice_email = "toctou@veil.test";
    let alice_password = "ToctouStrongPassword!2026";
    let alice_device = "dev-alice-toctou";
    let alice_passphrase = "toctou-keystore-passphrase";

    let (alice_uid, alice_totp) = harness
        .provision_user(
            alice_cli_cfg.path(),
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = harness
        .run_cli(
            alice_cli_cfg.path(),
            &[
                "workspace",
                "create",
                "--name",
                "TOCTOU Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;

    let txt_resource_id = harness
        .encrypt_fixture(
            alice_cli_cfg.path(),
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "secret.txt",
            "/Confidential/Secret.txt",
            Some("text/plain"),
            SAMPLE_TXT_BYTES,
        )
        .await;

    let nextcloud = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let pausing_backend = Arc::new(PausingStorageBackend::new(
        nextcloud as Arc<dyn StorageBackend>,
    ));

    let desktop_cfg = DesktopRuntimeConfig {
        server_url: harness.server_url.clone(),
        nextcloud_url: "http://127.0.0.1:8088".to_owned(),
        config_dir: alice_cli_cfg.path().to_path_buf(),
        sync_root: Some(harness.sync_root.path().to_path_buf()),
        storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal { sync_root: None },
        sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
        keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
        pinned_capability_key_fingerprint: None,
        kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
        require_blob_commitments: false,
    };
    let state = Arc::new(
        DesktopAppState::with_clock(desktop_cfg, harness.cli_clock())
            .unwrap()
            .with_storage_backend(Arc::clone(&pausing_backend) as Arc<dyn StorageBackend>),
    );

    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let display_protection = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "windows".to_owned(),
            },
            mock_protector.clone(),
        )
        .unwrap(),
    );
    state.attach_display_protection(Arc::clone(&display_protection));

    state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: None,
        })
        .await
        .expect("login");
    harness.advance_totp_window();
    let totp_code = harness.generate_totp_code(&alice_totp);
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp_code),
        })
        .await
        .expect("totp verify");

    display_protection
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .expect("initial protection succeeds");

    // Scenario A: Display protection fails mid-`.await` (without purge yet) while `get_blob()` is paused.
    let (entered_a, release_a) = pausing_backend.arm_next_get_blob().await;
    let state_a = Arc::clone(&state);
    let ws_a = workspace_id.clone();
    let res_a = txt_resource_id.clone();
    let open_task_a = tokio::spawn(async move {
        state_a
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_a,
                resource_id: res_a,
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_a.notified().await;
    // Degrade display protection mid-`.await`!
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(
        display_protection
            .verify_synthetic_query("main", "win32", "periodic_audit")
            .is_err()
    );
    release_a.notify_one();

    let outcome_a = open_task_a.await.expect("task A must not panic");
    assert!(
        matches!(outcome_a, Err(DesktopError::SecurityPolicyViolation(_))),
        "mid-.await display-protection failure must fail closed with SecurityPolicyViolation, got: {outcome_a:?}"
    );
    assert_eq!(
        state.open_document_session_count(),
        0,
        "no decrypted document may be committed after mid-.await protection failure"
    );

    // Restore protection before Scenario B.
    display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("restore protection");

    // Scenario B: Mid-`.await` purge_documents_for_display_protection_loss() + workspace scope
    // refresh (`purge_documents_not_in_workspace(&ws_id)`) + even if protection recovers before
    // `get_blob()` resumes -> MUST STILL fail closed via `display_protection_purge_epoch` / `failure_epoch`!
    let (entered_b, release_b) = pausing_backend.arm_next_get_blob().await;
    let state_b = Arc::clone(&state);
    let ws_b = workspace_id.clone();
    let res_b = txt_resource_id.clone();
    let open_task_b = tokio::spawn(async move {
        state_b
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_b,
                resource_id: res_b,
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                device_id: Some(alice_device.to_owned()),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
    });

    entered_b.notified().await;
    mock_protector.queue_apply_result(Err("transient DWM affinity failure".to_owned()));
    assert!(
        display_protection
            .protect_synthetic("main", "win32", "window_focused", Ok(()))
            .is_err()
    );
    let _ = state.purge_documents_for_display_protection_loss();
    // Simulate a concurrent workspace browse re-populating `active_workspace_scope == Some(ws_id)`.
    let _ = state.purge_documents_not_in_workspace(&workspace_id);
    // Even if protection recovers right before commit, the in-flight open witnessed a failure/purge!
    display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("protection recovered");
    release_b.notify_one();

    let outcome_b = open_task_b.await.expect("task B must not panic");
    assert!(
        matches!(outcome_b, Err(DesktopError::SecurityPolicyViolation(_))),
        "mid-.await purge + workspace scope refresh must fail closed with SecurityPolicyViolation, got: {outcome_b:?}"
    );
    assert_eq!(
        state.open_document_session_count(),
        0,
        "no decrypted document may be committed after mid-.await display-protection purge"
    );
}

#[tokio::test]
async fn browse_workspace_tree_closes_async_toctou_across_watch_sync_state_await() {
    let harness = DisplayProtectionHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cli_cfg = tempfile::tempdir().unwrap();
    let alice_email = "browse-toctou@veil.test";
    let alice_password = "BrowseToctouPassword!2026";
    let alice_device = "dev-alice-browse-toctou";
    let alice_passphrase = "browse-toctou-keystore-passphrase";

    let (alice_uid, alice_totp) = harness
        .provision_user(
            alice_cli_cfg.path(),
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = harness
        .run_cli(
            alice_cli_cfg.path(),
            &[
                "workspace",
                "create",
                "--name",
                "Browse TOCTOU Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;

    let _ = harness
        .encrypt_fixture(
            alice_cli_cfg.path(),
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "board.txt",
            "/Confidential/BoardPlan.txt",
            Some("text/plain"),
            SAMPLE_TXT_BYTES,
        )
        .await;

    let nextcloud = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let pausing_backend = Arc::new(PausingStorageBackend::new(
        nextcloud as Arc<dyn StorageBackend>,
    ));

    let desktop_cfg = DesktopRuntimeConfig {
        server_url: harness.server_url.clone(),
        nextcloud_url: "http://127.0.0.1:8088".to_owned(),
        config_dir: alice_cli_cfg.path().to_path_buf(),
        sync_root: Some(harness.sync_root.path().to_path_buf()),
        storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal { sync_root: None },
        sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
        keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
        pinned_capability_key_fingerprint: None,
        kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
        require_blob_commitments: false,
    };
    let state = Arc::new(
        DesktopAppState::with_clock(desktop_cfg, harness.cli_clock())
            .unwrap()
            .with_storage_backend(Arc::clone(&pausing_backend) as Arc<dyn StorageBackend>),
    );
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let _sync_hook = sync_mgr.attach_purge_hook(&state);

    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let display_protection = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "windows".to_owned(),
            },
            mock_protector.clone(),
        )
        .unwrap(),
    );
    state.attach_display_protection(Arc::clone(&display_protection));

    state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: None,
        })
        .await
        .expect("login");
    harness.advance_totp_window();
    let totp_code = harness.generate_totp_code(&alice_totp);
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp_code),
        })
        .await
        .expect("totp verify");

    // Before protection is applied, browse_workspace_tree MUST fail closed immediately.
    let (sink_pre, _rx_pre) = ChannelSyncEventSink::channel();
    let pre_err = sync_mgr
        .browse_workspace_tree(
            &state,
            BrowseWorkspaceRequest {
                workspace_id: workspace_id.clone(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            },
            sink_pre as Arc<dyn WorkspaceSyncEventSink>,
        )
        .await
        .expect_err("browse_workspace_tree must fail closed before window protection");
    assert!(matches!(pre_err, DesktopError::SecurityPolicyViolation(_)));
    assert!(!sync_mgr.is_watching());

    display_protection
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .expect("initial protection succeeds");

    // Case A: Degrade display protection while `watch_sync_state().await` is paused ->
    // MUST fail closed with SecurityPolicyViolation and stop the sync watcher immediately.
    let (entered_a, release_a) = pausing_backend.arm_next_watch_sync_state(None).await;
    let sync_a = Arc::clone(&sync_mgr);
    let state_a = Arc::clone(&state);
    let ws_a = workspace_id.clone();
    let (sink_a, _rx_a) = ChannelSyncEventSink::channel();
    let browse_task_a = tokio::spawn(async move {
        sync_a
            .browse_workspace_tree(
                &state_a,
                BrowseWorkspaceRequest {
                    workspace_id: ws_a,
                    device_id: Some(alice_device.to_owned()),
                    passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                },
                sink_a as Arc<dyn WorkspaceSyncEventSink>,
            )
            .await
    });

    entered_a.notified().await;
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(
        display_protection
            .verify_synthetic_query("main", "win32", "periodic_audit")
            .is_err()
    );
    release_a.notify_one();

    let outcome_a = browse_task_a.await.expect("task A must not panic");
    assert!(
        matches!(outcome_a, Err(DesktopError::SecurityPolicyViolation(_))),
        "Case A: mid-watch_sync_state display protection failure must fail closed, got: {outcome_a:?}"
    );
    assert!(
        !sync_mgr.is_watching(),
        "Case A: sync watcher must be stopped immediately on display protection degradation"
    );

    // Restore protection before Case B.
    display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("restore protection before Case B");

    // Case B: Transient display-protection failure + immediate recovery while
    // `watch_sync_state().await` is paused (`failure_epoch` bumped!) -> MUST STILL fail closed!
    let (entered_b, release_b) = pausing_backend.arm_next_watch_sync_state(None).await;
    let sync_b = Arc::clone(&sync_mgr);
    let state_b = Arc::clone(&state);
    let ws_b = workspace_id.clone();
    let (sink_b, _rx_b) = ChannelSyncEventSink::channel();
    let browse_task_b = tokio::spawn(async move {
        sync_b
            .browse_workspace_tree(
                &state_b,
                BrowseWorkspaceRequest {
                    workspace_id: ws_b,
                    device_id: Some(alice_device.to_owned()),
                    passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                },
                sink_b as Arc<dyn WorkspaceSyncEventSink>,
            )
            .await
    });

    entered_b.notified().await;
    let epoch_before_b = display_protection.failure_epoch();
    mock_protector.queue_apply_result(Err("transient DWM affinity glitch".to_owned()));
    assert!(
        display_protection
            .protect_synthetic("main", "win32", "window_focused", Ok(()))
            .is_err()
    );
    // Recover immediately so protection is healthy again before `watch_sync_state().await` resumes.
    display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("protection recovered during pause");
    assert!(
        display_protection.failure_epoch() > epoch_before_b,
        "transient failure must have bumped failure_epoch"
    );
    release_b.notify_one();

    let outcome_b = browse_task_b.await.expect("task B must not panic");
    assert!(
        matches!(outcome_b, Err(DesktopError::SecurityPolicyViolation(_))),
        "Case B: transient mid-watch_sync_state failure + recovery must fail closed via failure_epoch, got: {outcome_b:?}"
    );
    assert!(
        !sync_mgr.is_watching(),
        "Case B: sync watcher must be stopped immediately when failure_epoch changed"
    );

    // Case C: Degraded Offline fallback path on `watch_sync_state().await` MUST ALSO fail closed
    // when display protection degrades mid-`.await` (never returning a degraded WorkspaceTreeDto!).
    let (entered_c, release_c) = pausing_backend
        .arm_next_watch_sync_state(Some(StorageError::Offline("simulated offline".to_owned())))
        .await;
    let sync_c = Arc::clone(&sync_mgr);
    let state_c = Arc::clone(&state);
    let ws_c = workspace_id.clone();
    let (sink_c, _rx_c) = ChannelSyncEventSink::channel();
    let browse_task_c = tokio::spawn(async move {
        sync_c
            .browse_workspace_tree(
                &state_c,
                BrowseWorkspaceRequest {
                    workspace_id: ws_c,
                    device_id: Some(alice_device.to_owned()),
                    passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
                },
                sink_c as Arc<dyn WorkspaceSyncEventSink>,
            )
            .await
    });

    entered_c.notified().await;
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(
        display_protection
            .verify_synthetic_query("main", "win32", "periodic_audit")
            .is_err()
    );
    release_c.notify_one();

    let outcome_c = browse_task_c.await.expect("task C must not panic");
    assert!(
        matches!(outcome_c, Err(DesktopError::SecurityPolicyViolation(_))),
        "Case C: Offline fallback path must not return WorkspaceTreeDto after display protection loss, got: {outcome_c:?}"
    );
    assert!(!sync_mgr.is_watching());

    // After restoring verified protection, a fresh browse succeeds cleanly and starts watching.
    display_protection
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .expect("restore protection for clean browse");
    let (sink_ok, _rx_ok) = ChannelSyncEventSink::channel();
    let tree = sync_mgr
        .browse_workspace_tree(
            &state,
            BrowseWorkspaceRequest {
                workspace_id,
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase.to_owned())),
            },
            sink_ok as Arc<dyn WorkspaceSyncEventSink>,
        )
        .await
        .expect("clean browse succeeds when display protection remains verified");
    assert_eq!(tree.display_name, "Browse TOCTOU Vault");
    assert_eq!(tree.total_files, 1);
    assert!(sync_mgr.is_watching());
    let _ = sync_mgr.stop_and_purge();
}
