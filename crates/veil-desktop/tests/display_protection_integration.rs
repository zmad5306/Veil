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

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroIsize;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Arc;

use chrono::Utc;
use clap::Parser as _;
use raw_window_handle::{AppKitWindowHandle, RawWindowHandle, Win32WindowHandle, XlibWindowHandle};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tauri::ipc::{InvokeResponseBody, IpcResponse as _};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore, run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DisplayProtectionConfig,
    DisplayProtectionEnforcement, DisplayProtectionManager, DisplayProtectionSnapshotDto,
    EditorIoOpenRequest, EditorIoService, EditorOpenSessionRequest, EditorRuntimeManager,
    LoginRequest, OpenDocumentSessionRequest, VerifyTotpRequest, ViewOnlyDocumentRequest,
    ViewerState, attach_viewer_purge_hook, fetch_view_only_payload_inner,
    open_view_only_descriptor_inner, validate_embedded_security_configs,
};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureBehavior,
    MockDisplayCaptureProtector,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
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

fn synthetic_win32_handle() -> RawWindowHandle {
    RawWindowHandle::Win32(Win32WindowHandle::new(
        NonZeroIsize::new(0x1234).expect("non-zero hwnd"),
    ))
}

fn synthetic_appkit_handle() -> RawWindowHandle {
    RawWindowHandle::AppKit(AppKitWindowHandle::new(
        NonNull::<core::ffi::c_void>::dangling(),
    ))
}

fn synthetic_xlib_handle() -> RawWindowHandle {
    RawWindowHandle::Xlib(XlibWindowHandle::new(99))
}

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

        let mut config = ServerConfig::from_lookup(|_| None).unwrap();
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

#[test]
fn config_parsing_and_validation_rejects_allow_capture_fail_closed() {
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
}

#[test]
fn platform_adaptive_vs_strict_fail_closed_matrix() {
    // 1. Windows PlatformAdaptive: fails closed on empty, unsupported, unprotected, unverified, or Tauri error.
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

        let handle = if platform == "windows" {
            synthetic_win32_handle()
        } else {
            synthetic_appkit_handle()
        };

        // UnsupportedOnPlatform on Windows/macOS -> denied.
        let unsup_err = mgr
            .protect_raw_handle("main", handle, "window_created", Ok(()))
            .expect_err("UnsupportedOnPlatform must fail closed on Windows/macOS");
        assert!(matches!(
            unsup_err,
            DesktopError::SecurityPolicyViolation(_)
        ));
        assert!(!mgr.snapshot().sensitive_documents_allowed);

        // Unverified readback -> denied.
        mock.set_default_behavior(MockDisplayCaptureBehavior::UnverifiedReadback);
        let unverified_err = mgr
            .protect_raw_handle("main", handle, "window_focused", Ok(()))
            .expect_err("unverified readback must fail closed");
        assert!(matches!(
            unverified_err,
            DesktopError::SecurityPolicyViolation(_)
        ));
        assert!(!mgr.snapshot().sensitive_documents_allowed);

        // Tauri set_content_protected failure -> denied even when mock apply verified.
        mock.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
        let tauri_err = mgr
            .protect_raw_handle(
                "main",
                handle,
                "window_focused",
                Err("set_content_protected failed".to_owned()),
            )
            .expect_err("Tauri defense-in-depth failure must fail closed on Windows/macOS");
        assert!(matches!(
            tauri_err,
            DesktopError::SecurityPolicyViolation(_)
        ));

        // Verified protection -> allowed!
        let ok_record = mgr
            .protect_raw_handle("main", handle, "window_focused", Ok(()))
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
        .protect_raw_handle("main", synthetic_xlib_handle(), "window_created", Ok(()))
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
        .protect_raw_handle("main", synthetic_xlib_handle(), "window_focused", Ok(()))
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
        linux_strict.protect_raw_handle("main", synthetic_xlib_handle(), "window_created", Ok(())),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    strict_mock.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
    linux_strict
        .protect_raw_handle("main", synthetic_xlib_handle(), "ipc_verify", Ok(()))
        .expect("StrictFailClosed allows once verified readback succeeds");
    linux_strict
        .ensure_sensitive_document_access_allowed()
        .expect("StrictFailClosed allows access");
}

#[test]
fn lifecycle_reapplication_query_and_window_destruction() {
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

    let handle = synthetic_appkit_handle();
    for trigger in [
        "window_created",
        "window_focused",
        "window_moved",
        "window_resized",
        "scale_factor_changed",
    ] {
        let rec = mgr
            .protect_raw_handle("main", handle, trigger, Ok(()))
            .expect("lifecycle re-application succeeds");
        assert!(rec.compliant);
        assert_eq!(rec.last_trigger, trigger);
        assert_eq!(
            rec.status,
            Some(DisplayCaptureStatus::Protected {
                mode: DisplayCaptureMode::ExcludeFromCapture,
                verified_readback: true,
            })
        );
    }

    // Live query verification via `DisplayCaptureProtector::query`.
    let queried = mgr
        .verify_raw_handle_query("main", handle, "periodic_audit")
        .expect("live query succeeds");
    assert!(queried.compliant);
    assert_eq!(queried.apply_count, 6);
    assert_eq!(queried.verified_apply_count, 6);
    assert_eq!(mock.apply_count(), 5);
    assert_eq!(mock.query_count(), 1);

    // Snapshot serializes cleanly without secrets.
    let snap = mgr.snapshot();
    assert!(snap.sensitive_documents_allowed);
    assert!(snap.denial_reason.is_none());
    assert_eq!(snap.windows.len(), 1);
    let snap_json = serde_json::to_string(&snap).expect("serialize snapshot");
    let snap_parsed: DisplayProtectionSnapshotDto =
        serde_json::from_str(&snap_json).expect("deserialize snapshot");
    assert_eq!(snap_parsed, snap);

    // Unregistering the last window (`WindowEvent::Destroyed`) returns macOS/Windows to fail-closed.
    mgr.unregister_window("main");
    let destroyed_err = mgr
        .ensure_sensitive_document_access_allowed()
        .expect_err("destroyed window leaves zero protected windows -> fail closed");
    assert!(matches!(
        destroyed_err,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert!(!mgr.snapshot().sensitive_documents_allowed);
}

#[tokio::test]
async fn end_to_end_verified_protection_allows_and_faults_fail_closed_across_open_viewer_and_editor()
 {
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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
    let ws_out = harness
        .run_cli(
            alice_cli_cfg.path(),
            &[
                "workspace",
                "create",
                "--name",
                "Display Protection Vault",
                "--totp-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "editor")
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

    // Spin up real DesktopAppState + ViewerState + EditorRuntimeManager + EditorIoService.
    let desktop_cfg = DesktopRuntimeConfig {
        server_url: harness.server_url.clone(),
        nextcloud_url: "http://127.0.0.1:8088".to_owned(),
        config_dir: alice_cli_cfg.path().to_path_buf(),
        sync_root: Some(harness.sync_root.path().to_path_buf()),
        pinned_capability_key_fingerprint: None,
        kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
    };
    let state = Arc::new(DesktopAppState::with_clock(desktop_cfg, harness.cli_clock()).unwrap());
    let viewer = Arc::new(ViewerState::new());
    let _viewer_hook = attach_viewer_purge_hook(&state, &viewer);
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _editor_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _editor_io_hook = editor_io.attach_to_desktop_state(&state);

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

    // 1. BEFORE window creation/protection: open_document_session AND editor_io MUST fail closed!
    let pre_open_err = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_resource_id.clone(),
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(alice_device.to_owned()),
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
                passphrase: SecretText::new(alice_passphrase.to_owned()),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(expected_session_id),
                close_previous_editor_sessions: false,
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
    let win_handle = synthetic_win32_handle();
    let protected = display_protection
        .protect_raw_handle("main", win_handle, "window_created", Ok(()))
        .expect("window_created display protection succeeds");
    assert!(protected.compliant);
    assert_eq!(
        protected.status,
        Some(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        })
    );

    // 3. With verified protection active: open_document_session, viewer, editor, and editor_io ALL succeed.
    let pdf_doc = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_resource_id.clone(),
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(alice_device.to_owned()),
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

    let txt_doc = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: txt_resource_id.clone(),
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(alice_device.to_owned()),
        })
        .await
        .expect("open TXT document succeeds when display protection is verified");

    let editor_buf = editor
        .open_session(
            &state,
            EditorOpenSessionRequest {
                document_session_id: txt_doc.document_session_id,
                expected_session_id: Some(expected_session_id),
            },
        )
        .expect("editor.open_session succeeds when display protection is verified");
    assert_eq!(editor_buf.document_session_id, txt_doc.document_session_id);

    let editor_io_open = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: workspace_id.clone(),
                resource_id: txt_resource_id.clone(),
                passphrase: SecretText::new(alice_passphrase.to_owned()),
                device_id: Some(alice_device.to_owned()),
                expected_session_id: Some(expected_session_id),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .expect("editor_io.open_editable_document succeeds when display protection is verified");
    assert_eq!(editor_io_open.document.workspace_id, workspace_id);
    assert!(state.open_document_session_count() >= 3);

    // 4. Simulate mid-session OS failure on focus restoration (e.g., SetWindowDisplayAffinity denied).
    mock_protector.set_default_behavior(MockDisplayCaptureBehavior::Fail(
        "SetWindowDisplayAffinity(0x1) failed: ERROR_ACCESS_DENIED".to_owned(),
    ));
    let focus_err = display_protection
        .protect_raw_handle("main", win_handle, "window_focused", Ok(()))
        .expect_err("focus re-verification failure must fail closed");
    assert!(matches!(
        focus_err,
        DesktopError::SecurityPolicyViolation(_)
    ));

    // Mirror lib.rs on_window_event purge handler upon display-protection loss.
    let purge_summary = state.purge_documents_for_display_protection_loss();
    assert!(purge_summary.purged_document_sessions >= 3);
    assert!(purge_summary.purged_secret_targets >= 6);
    assert_eq!(state.open_document_session_count(), 0);
    // User remains authenticated (not logged out), only active document plaintexts were purged.
    assert_eq!(
        state
            .authenticated_session_id()
            .expect("session stays authenticated"),
        expected_session_id
    );

    // Every sensitive document path MUST now fail closed with SecurityPolicyViolation!
    assert!(matches!(
        state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: workspace_id.clone(),
                resource_id: pdf_resource_id.clone(),
                passphrase: SecretText::new(alice_passphrase.to_owned()),
                device_id: Some(alice_device.to_owned()),
            })
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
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
                document_session_id: txt_doc.document_session_id,
                expected_session_id: Some(expected_session_id),
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        editor_io
            .open_editable_document(
                &state,
                &editor,
                EditorIoOpenRequest {
                    workspace_id: workspace_id.clone(),
                    resource_id: txt_resource_id.clone(),
                    passphrase: SecretText::new(alice_passphrase.to_owned()),
                    device_id: Some(alice_device.to_owned()),
                    expected_session_id: Some(expected_session_id),
                    close_previous_editor_sessions: false,
                },
            )
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 5. Simulate readback mismatch (`verified_readback: false`) -> remains fail-closed!
    mock_protector.set_default_behavior(MockDisplayCaptureBehavior::UnverifiedReadback);
    assert!(matches!(
        display_protection.protect_raw_handle("main", win_handle, "window_moved", Ok(())),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: workspace_id.clone(),
                resource_id: pdf_resource_id.clone(),
                passphrase: SecretText::new(alice_passphrase.to_owned()),
                device_id: Some(alice_device.to_owned()),
            })
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 6. Restore verified protection -> sensitive document access recovers cleanly!
    mock_protector.set_default_behavior(MockDisplayCaptureBehavior::VerifiedApply);
    let recovered = display_protection
        .protect_raw_handle("main", win_handle, "ipc_verify", Ok(()))
        .expect("re-verification restores compliant state");
    assert!(recovered.compliant);

    let reopened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id: pdf_resource_id,
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(alice_device.to_owned()),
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
