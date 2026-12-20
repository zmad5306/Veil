//! End-to-end integration tests for the embedded document editor runtime (Issue #36;
//! ADR-001; HLR §5, §6, §7):
//! 1. Fail-closed loopback / OS IPC transport binding enforcement.
//! 2. Health checks, degraded state detection, and live status transitions.
//! 3. Crash detection & automatic bounded crash recovery with fail-closed exhaustion.
//! 4. Forced deterministic teardown on `close_document_session`, `lock_session`,
//!    `logout`, `purge_all_for_window_close`, `purge_all_for_app_exit`, and `Drop`.
//! 5. Genuine `.txt`, `.docx`, `.xlsx`, and `.pptx` routing, structured edits,
//!    pure-safe ZIP/OOXML round-trip, and verification of zero plaintext files on disk.
//! 6. Fail-closed rejection of `ViewOnly` capabilities, view-only formats (`.pdf`,
//!    `.png`, `.jpg`, `.webp`), unauthenticated/locked sessions, and stale
//!    `expected_session_id`.
//! 7. Real `LocalHeadlessEditorBackend` loopback socket reservation and cross-platform
//!    subprocess spawn, liveness probe, and forced kill/reap verification.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::large_futures
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::{Duration, Instant};

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DocxDocument, EditableDocumentContent,
    EditableDocumentFormat, EditorApplyEditRequest, EditorBackendStatus, EditorBindConfig,
    EditorBindEndpoint, EditorEditOperation, EditorOpenSessionRequest, EditorRuntimeBackend,
    EditorRuntimeConfig, EditorRuntimeHealth, EditorRuntimeManager,
    GetDocumentWatermarkSpecRequest, LocalHeadlessEditorBackend, LocalHeadlessEditorConfig,
    LoginRequest, OpenDocumentSessionRequest, PptxDocument, PptxSlide, SessionLifecycleStatus,
    SimulatedEditorBackend, VerifyTotpRequest, XlsxDocument, XlsxSheet, parse_document_bytes,
    serialize_document_content,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-editor-it-bootstrap-secret-2026";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct EditorTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl EditorTestHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "3c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x3c; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 180;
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
            "editor-it".to_owned(),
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
        let password = "AdminEditorPassword!99";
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

    async fn upload_encrypted_document(
        &self,
        config_dir: &Path,
        workspace_id: &str,
        passphrase: &str,
        totp_secret: &str,
        filename: &str,
        virtual_path: &str,
        payload: &[u8],
    ) -> String {
        let staging_dir = tempfile::tempdir().unwrap();
        let local_file = staging_dir.path().join(filename);
        fs::write(&local_file, payload).unwrap();

        self.advance_totp_window();
        let totp_code = self.generate_totp_code(totp_secret);
        let mut up_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), totp_code]);
        let up = self
            .run_cli(
                config_dir,
                &[
                    "encrypt",
                    "--workspace-id",
                    workspace_id,
                    "--input",
                    local_file.to_str().unwrap(),
                    "--virtual-path",
                    virtual_path,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut up_in,
            )
            .await;
        // Staging TempDir drops immediately after upload, leaving zero plaintext on disk.
        up["resource_id"].as_str().unwrap().to_owned()
    }

    fn desktop_state(&self, config_dir: &Path) -> DesktopAppState {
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
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            self.cli_clock(),
        )
        .unwrap()
    }
}

fn assert_dir_contains_no_plaintext(root: &Path, needles: &[&[u8]]) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = fs::read(&path) {
                for needle in needles {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == *needle),
                        "plaintext sentinel found on disk at `{}`!",
                        path.display()
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Loopback / OS IPC Binding & Security Policy Enforcement
// ---------------------------------------------------------------------------

#[test]
fn loopback_and_os_ipc_binding_enforced_fail_closed() {
    let backend = Arc::new(SimulatedEditorBackend::new());

    // Valid IPv4 loopback + network disabled
    let valid_v4 = EditorRuntimeConfig::default();
    let mgr_v4 = EditorRuntimeManager::new(valid_v4, Arc::clone(&backend) as _).unwrap();
    let health = mgr_v4.ensure_healthy().unwrap();
    assert_eq!(health.health, EditorRuntimeHealth::Healthy);
    assert!(health.external_network_disabled);
    assert!(health.disk_persistence_disabled);
    let ep = health.bound_endpoint.as_deref().unwrap();
    assert!(
        ep.starts_with("127.0.0.1:"),
        "expected loopback endpoint, got {ep}"
    );
    let _ = mgr_v4.shutdown_all_for_purge("test_done");

    // Valid safe OS IPC channel
    let valid_ipc = EditorRuntimeConfig {
        bind: EditorBindConfig::os_ipc("veil_editor_ipc_01"),
        ..EditorRuntimeConfig::default()
    };
    let mgr_ipc = EditorRuntimeManager::new(valid_ipc, Arc::clone(&backend) as _).unwrap();
    let ipc_health = mgr_ipc.ensure_healthy().unwrap();
    assert_eq!(
        ipc_health.bound_endpoint.as_deref(),
        Some("ipc://veil_editor_ipc_01")
    );
    let _ = mgr_ipc.shutdown_all_for_purge("test_done");

    // Reject non-loopback IPs fail-closed
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    ] {
        let cfg = EditorRuntimeConfig {
            bind: EditorBindConfig {
                endpoint: EditorBindEndpoint::LoopbackTcp {
                    bind_addr: bad_ip,
                    port: 0,
                },
                external_network_disabled: true,
            },
            ..EditorRuntimeConfig::default()
        };
        assert!(
            matches!(
                EditorRuntimeManager::new(cfg, Arc::clone(&backend) as _),
                Err(DesktopError::SecurityPolicyViolation(_))
            ),
            "expected non-loopback {bad_ip} to fail closed"
        );
    }

    // Reject external_network_disabled: false
    let net_enabled_cfg = EditorRuntimeConfig {
        bind: EditorBindConfig {
            endpoint: EditorBindEndpoint::LoopbackTcp {
                bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
            external_network_disabled: false,
        },
        ..EditorRuntimeConfig::default()
    };
    assert!(matches!(
        EditorRuntimeManager::new(net_enabled_cfg, Arc::clone(&backend) as _),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // Reject disable_disk_persistence: false
    let disk_enabled_cfg = EditorRuntimeConfig {
        disable_disk_persistence: false,
        ..EditorRuntimeConfig::default()
    };
    assert!(matches!(
        EditorRuntimeManager::new(disk_enabled_cfg, Arc::clone(&backend) as _),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // Reject unsafe IPC channel names
    for bad_name in [
        "",
        "../escape",
        "/tmp/sock",
        "win\\pipe",
        "bad channel",
        ".dot",
    ] {
        let cfg = EditorRuntimeConfig {
            bind: EditorBindConfig::os_ipc(bad_name),
            ..EditorRuntimeConfig::default()
        };
        assert!(
            matches!(
                EditorRuntimeManager::new(cfg, Arc::clone(&backend) as _),
                Err(DesktopError::SecurityPolicyViolation(_))
            ),
            "expected unsafe IPC channel `{bad_name}` to fail closed"
        );
    }
}

// ---------------------------------------------------------------------------
// 2 & 3. Health Checks, Crash Detection, Bounded Recovery & Fail-Closed Exhaustion
// ---------------------------------------------------------------------------

#[test]
fn health_checks_crash_detection_bounded_recovery_and_fail_closed_exhaustion() {
    let backend = Arc::new(SimulatedEditorBackend::new());
    let cfg = EditorRuntimeConfig {
        bind: EditorBindConfig::loopback_ephemeral(),
        max_restarts: 2,
        restart_backoff_ms: 1,
        max_document_bytes: 1024 * 1024,
        disable_disk_persistence: true,
        ..EditorRuntimeConfig::default()
    };
    let manager = EditorRuntimeManager::new(cfg, Arc::clone(&backend) as _).unwrap();

    // Initially stopped
    assert_eq!(manager.probe_health().health, EditorRuntimeHealth::Stopped);

    // Start cleanly
    let started = manager.ensure_healthy().unwrap();
    assert_eq!(started.health, EditorRuntimeHealth::Healthy);
    assert_eq!(started.restart_count, 0);
    assert_eq!(backend.metrics().start_count, 1);

    // Simulate crash -> probe detects Degraded
    backend.inject_crash("worker segfault");
    let degraded = manager.probe_health();
    assert_eq!(degraded.health, EditorRuntimeHealth::Degraded);
    assert!(degraded.detail.contains("worker segfault"));

    // health_status() triggers automatic bounded recovery back to Healthy
    let recovered = manager.health_status().unwrap();
    assert_eq!(recovered.health, EditorRuntimeHealth::Healthy);
    assert_eq!(recovered.restart_count, 1);
    assert_eq!(backend.metrics().start_count, 2);

    // Crash again while future starts fail -> exhausts max_restarts (2) and fails closed
    backend.inject_crash("second fatal crash");
    backend.fail_next_starts(10);
    let err = manager.ensure_healthy().unwrap_err();
    assert!(matches!(err, DesktopError::Runtime(_)));

    let failed = manager.probe_health();
    assert_eq!(failed.health, EditorRuntimeHealth::Failed);
    assert_eq!(failed.restart_count, 2);

    // Subsequent ensure_healthy remains fail-closed without infinite restart loops
    let start_count_before = backend.metrics().start_count;
    assert!(matches!(
        manager.ensure_healthy(),
        Err(DesktopError::Runtime(_))
    ));
    assert_eq!(backend.metrics().start_count, start_count_before);

    // Forced teardown cleanly resets back to Stopped
    let teardown = manager.shutdown_all_for_purge("manual_reset");
    assert_eq!(teardown.reason, "manual_reset");
    assert_eq!(manager.probe_health().health, EditorRuntimeHealth::Stopped);
}

// ---------------------------------------------------------------------------
// 4, 5 & 6. Full End-to-End Integration: Formats, Zero-Disk, ViewOnly Rejection,
// Session Continuity, and Forced Teardown on Lock / Logout / Window Close / Exit / Drop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_formats_editing_zero_disk_view_only_rejection_and_teardown() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_cfg");
    let bob_cfg = harness.work_dir.path().join("bob_cfg");
    let alice_email = "alice.editor@veil.test";
    let alice_pw = "AliceEditorPassword!2026";
    let alice_pass = "AliceKeystorePassphrase!2026";
    let alice_dev = "dev_alice_editor_01";

    let bob_email = "bob.viewer@veil.test";
    let bob_pw = "BobViewerPassword!2026";
    let bob_pass = "BobKeystorePassphrase!2026";
    let bob_dev = "dev_bob_viewer_01";

    let (alice_uid, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let (bob_uid, bob_totp) = harness
        .provision_user(&bob_cfg, bob_email, bob_pw, bob_dev, bob_pass)
        .await;

    // Create workspace via CLI and grant Alice `editor` and Bob `viewer` (`ViewOnly`).
    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let ws = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Board Docs",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws["workspace_id"].as_str().unwrap().to_owned();
    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;
    harness
        .assign_role(&mut admin, &workspace_id, &bob_uid, "viewer")
        .await;

    // Build genuine .txt, .docx, .xlsx, .pptx payloads plus view-only .pdf & .png.
    let txt_initial = b"Initial plaintext memo line 1\nLine 2";
    let docx_initial = serialize_document_content(&EditableDocumentContent::Docx(DocxDocument {
        paragraphs: vec![
            "Executive Summary".to_owned(),
            "Confidential Q4 roadmap".to_owned(),
        ],
    }))
    .unwrap();
    let xlsx_initial = serialize_document_content(&EditableDocumentContent::Xlsx(XlsxDocument {
        sheets: vec![XlsxSheet {
            name: "Budget".to_owned(),
            rows: vec![
                vec!["Item".to_owned(), "Amount".to_owned()],
                vec!["Compute".to_owned(), "12000".to_owned()],
            ],
        }],
    }))
    .unwrap();
    let pptx_initial = serialize_document_content(&EditableDocumentContent::Pptx(PptxDocument {
        slides: vec![PptxSlide {
            title: "Launch Plan".to_owned(),
            body: "Phase 2\nPhase 3".to_owned(),
        }],
    }))
    .unwrap();
    let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";

    let txt_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "notes.txt",
            "/Docs/notes.txt",
            txt_initial,
        )
        .await;
    let docx_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "memo.docx",
            "/Docs/memo.docx",
            &docx_initial,
        )
        .await;
    let xlsx_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "budget.xlsx",
            "/Docs/budget.xlsx",
            &xlsx_initial,
        )
        .await;
    let pptx_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "deck.pptx",
            "/Docs/deck.pptx",
            &pptx_initial,
        )
        .await;
    let pdf_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "contract.pdf",
            "/Docs/contract.pdf",
            pdf_bytes,
        )
        .await;
    let png_res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "diagram.png",
            "/Docs/diagram.png",
            png_bytes,
        )
        .await;

    // Share `notes.txt` with Bob (who holds `viewer` -> `ViewOnly` capability).
    harness.advance_totp_window();
    let share_code = harness.generate_totp_code(&alice_totp);
    let mut share_in = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), share_code]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &bob_uid,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // Set up Alice's DesktopAppState + EditorRuntimeManager attached via PurgeRegistry hook.
    let alice_state = Arc::new(harness.desktop_state(&alice_cfg));
    let sim_backend = Arc::new(SimulatedEditorBackend::new());
    let editor_mgr = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig {
                restart_backoff_ms: 1,
                ..EditorRuntimeConfig::default()
            },
            Arc::clone(&sim_backend) as _,
        )
        .unwrap(),
    );
    let _hook = editor_mgr.attach_to_desktop_state(&alice_state);

    // Unauthenticated call fails closed
    assert!(matches!(
        editor_mgr.open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: Uuid::new_v4(),
                expected_session_id: None,
                read_only: false,
            }
        ),
        Err(DesktopError::NotAuthenticated(_))
    ));

    // Authenticate Alice with TOTP MFA
    harness.advance_totp_window();
    let login_totp = harness.generate_totp_code(&alice_totp);
    let alice_sess = alice_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let alice_session_id = alice_sess.session_id.unwrap();

    // Open all 4 editable documents in DesktopAppState + EditorRuntimeManager
    let open_doc = |res_id: String| {
        let state = Arc::clone(&alice_state);
        let ws = workspace_id.clone();
        async move {
            state
                .open_document_session(OpenDocumentSessionRequest {
                    workspace_id: ws,
                    resource_id: res_id,
                    device_id: Some(alice_dev.to_owned()),
                    passphrase: Some(SecretText::new(alice_pass)),
                    read_only: false,
                    skip_edit_lease: false,
                })
                .await
                .unwrap()
        }
    };

    let txt_doc = open_doc(txt_res_id.clone()).await;
    let docx_doc = open_doc(docx_res_id).await;
    let xlsx_doc = open_doc(xlsx_res_id).await;
    let pptx_doc = open_doc(pptx_res_id).await;
    let pdf_doc = open_doc(pdf_res_id).await;
    let png_doc = open_doc(png_res_id).await;

    assert_eq!(txt_doc.access_mode, CapabilityAccessMode::Editable);

    // Stale expected_session_id fails closed
    assert!(matches!(
        editor_mgr.open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: txt_doc.document_session_id,
                expected_session_id: Some(Uuid::new_v4()),
                read_only: false,
            }
        ),
        Err(DesktopError::SessionLocked(_))
    ));

    // View-only formats (.pdf, .png) fail closed even with Editable capability
    assert!(matches!(
        editor_mgr.open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: pdf_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            }
        ),
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert!(matches!(
        editor_mgr.open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: png_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            }
        ),
        Err(DesktopError::CapabilityDenied(_))
    ));

    // 1) Edit .txt in memory
    let txt_sentinel = "EDIT_TXT_IN_MEMORY_SENTINEL_9911";
    let txt_buf = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: txt_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(txt_buf.format, EditableDocumentFormat::Txt);
    assert!(!txt_buf.dirty);
    let txt_updated = editor_mgr
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: txt_doc.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: format!("Updated text: {txt_sentinel}"),
                },
            },
        )
        .unwrap();
    assert!(txt_updated.dirty);
    assert_eq!(txt_updated.revision, 2);
    assert_ne!(txt_updated.plaintext_sha256, txt_buf.plaintext_sha256);
    let txt_raw = editor_mgr
        .snapshot_plaintext_bytes(&alice_state, txt_doc.document_session_id)
        .unwrap();
    assert_eq!(
        txt_raw.as_slice(),
        format!("Updated text: {txt_sentinel}").as_bytes()
    );

    // 2) Edit .docx in memory & verify valid ZIP/OOXML round-trip
    let docx_sentinel = "EDIT_DOCX_PARAGRAPH_SENTINEL_8822";
    let _docx_buf = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: docx_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            },
        )
        .unwrap();
    let docx_updated = editor_mgr
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: docx_doc.document_session_id,
                operation: EditorEditOperation::AppendDocxParagraph {
                    text: docx_sentinel.to_owned(),
                },
            },
        )
        .unwrap();
    assert_eq!(docx_updated.revision, 2);
    let docx_bytes = editor_mgr
        .snapshot_plaintext_bytes(&alice_state, docx_doc.document_session_id)
        .unwrap();
    assert_eq!(&docx_bytes[..4], b"PK\x03\x04");
    let docx_parsed = parse_document_bytes(EditableDocumentFormat::Docx, &docx_bytes).unwrap();
    assert_eq!(
        docx_parsed,
        EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec![
                "Executive Summary".to_owned(),
                "Confidential Q4 roadmap".to_owned(),
                docx_sentinel.to_owned(),
            ],
        })
    );

    // 3) Edit .xlsx in memory & verify valid ZIP/OOXML round-trip
    let xlsx_sentinel = "EDIT_XLSX_CELL_SENTINEL_7733";
    let _xlsx_buf = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: xlsx_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            },
        )
        .unwrap();
    let _ = editor_mgr
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: xlsx_doc.document_session_id,
                operation: EditorEditOperation::SetXlsxCell {
                    sheet_index: 0,
                    row: 1,
                    col: 1,
                    value: xlsx_sentinel.to_owned(),
                },
            },
        )
        .unwrap();
    let _ = editor_mgr
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: xlsx_doc.document_session_id,
                operation: EditorEditOperation::AddXlsxSheet {
                    name: "Forecast".to_owned(),
                },
            },
        )
        .unwrap();
    let xlsx_bytes = editor_mgr
        .snapshot_plaintext_bytes(&alice_state, xlsx_doc.document_session_id)
        .unwrap();
    let xlsx_parsed = parse_document_bytes(EditableDocumentFormat::Xlsx, &xlsx_bytes).unwrap();
    match &xlsx_parsed {
        EditableDocumentContent::Xlsx(wb) => {
            assert_eq!(wb.sheets.len(), 2);
            assert_eq!(wb.sheets[0].rows[1][1], xlsx_sentinel);
            assert_eq!(wb.sheets[1].name, "Forecast");
        }
        other => panic!("expected Xlsx, got {other:?}"),
    }

    // 4) Edit .pptx in memory & verify valid ZIP/OOXML round-trip
    let pptx_sentinel = "EDIT_PPTX_SLIDE_SENTINEL_6644";
    let _pptx_buf = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: pptx_doc.document_session_id,
                expected_session_id: Some(alice_session_id),
                read_only: false,
            },
        )
        .unwrap();
    let _ = editor_mgr
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: pptx_doc.document_session_id,
                operation: EditorEditOperation::AddPptxSlide {
                    title: "Security Review".to_owned(),
                    body: pptx_sentinel.to_owned(),
                },
            },
        )
        .unwrap();
    let pptx_bytes = editor_mgr
        .snapshot_plaintext_bytes(&alice_state, pptx_doc.document_session_id)
        .unwrap();
    let pptx_parsed = parse_document_bytes(EditableDocumentFormat::Pptx, &pptx_bytes).unwrap();
    match &pptx_parsed {
        EditableDocumentContent::Pptx(deck) => {
            assert_eq!(deck.slides.len(), 2);
            assert_eq!(deck.slides[1].body, pptx_sentinel);
        }
        other => panic!("expected Pptx, got {other:?}"),
    }

    // Verify ZERO plaintext edit sentinels exist anywhere on disk in sync_root or work_dir!
    let sentinels: [&[u8]; 4] = [
        txt_sentinel.as_bytes(),
        docx_sentinel.as_bytes(),
        xlsx_sentinel.as_bytes(),
        pptx_sentinel.as_bytes(),
    ];
    assert_dir_contains_no_plaintext(harness.sync_root.path(), &sentinels);
    assert_dir_contains_no_plaintext(harness.work_dir.path(), &sentinels);

    // Closing a single DesktopAppState document automatically purges its editor session via per-doc hook
    assert_eq!(editor_mgr.active_session_count(), 4);
    let _ = alice_state
        .close_document_session(pptx_doc.document_session_id)
        .unwrap();
    assert_eq!(editor_mgr.active_session_count(), 3);
    assert!(matches!(
        editor_mgr.get_buffer(&alice_state, pptx_doc.document_session_id),
        Err(DesktopError::DocumentSessionNotFound(_))
    ));

    // Lock session -> forced teardown hook stops runtime & clears all remaining editor sessions
    let stops_before_lock = sim_backend.metrics().stop_count;
    let _ = alice_state.lock_session();
    assert_eq!(editor_mgr.active_session_count(), 0);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );
    assert!(sim_backend.metrics().stop_count > stops_before_lock);

    // Re-authenticate Alice, re-open txt, and verify logout, window_close, app_exit teardowns
    harness.advance_totp_window();
    let relogin_totp = harness.generate_totp_code(&alice_totp);
    let _ = alice_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    let _ = alice_state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(relogin_totp),
        })
        .await
        .unwrap();
    let reopened = open_doc(txt_res_id.clone()).await;
    let _ = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: reopened.document_session_id,
                expected_session_id: None,
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(editor_mgr.active_session_count(), 1);

    // Window close forced teardown
    let _ = alice_state.purge_all_for_window_close();
    assert_eq!(editor_mgr.active_session_count(), 0);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );

    // Re-authenticate & verify logout teardown
    harness.advance_totp_window();
    let logout_totp = harness.generate_totp_code(&alice_totp);
    let _ = alice_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(logout_totp)),
        })
        .await
        .unwrap();
    let reopened_2 = open_doc(txt_res_id.clone()).await;
    let _ = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: reopened_2.document_session_id,
                expected_session_id: None,
                read_only: false,
            },
        )
        .unwrap();
    let _ = alice_state.logout().await.unwrap();
    assert_eq!(editor_mgr.active_session_count(), 0);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );

    // Re-authenticate & verify app_exit teardown
    harness.advance_totp_window();
    let exit_totp = harness.generate_totp_code(&alice_totp);
    let _ = alice_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(exit_totp)),
        })
        .await
        .unwrap();
    let reopened_3 = open_doc(txt_res_id.clone()).await;
    let _ = editor_mgr
        .open_session(
            &alice_state,
            EditorOpenSessionRequest {
                document_session_id: reopened_3.document_session_id,
                expected_session_id: None,
                read_only: false,
            },
        )
        .unwrap();
    let _ = alice_state.purge_all_for_app_exit();
    assert_eq!(editor_mgr.active_session_count(), 0);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );

    // Verify Bob (`ViewOnly` capability) is rejected fail-closed by EditorRuntimeManager!
    let bob_state = Arc::new(harness.desktop_state(&bob_cfg));
    harness.advance_totp_window();
    let bob_code = harness.generate_totp_code(&bob_totp);
    let _ = bob_state
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_pw),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();
    let bob_doc = bob_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: txt_res_id,
            device_id: Some(bob_dev.to_owned()),
            passphrase: Some(SecretText::new(bob_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(bob_doc.access_mode, CapabilityAccessMode::ViewOnly);
    assert!(matches!(
        editor_mgr.open_session(
            &bob_state,
            EditorOpenSessionRequest {
                document_session_id: bob_doc.document_session_id,
                expected_session_id: None,
                read_only: false,
            }
        ),
        Err(DesktopError::CapabilityDenied(_))
    ));

    // Verify Drop deterministically stops backend
    let drop_backend = Arc::new(SimulatedEditorBackend::new());
    {
        let temp_mgr = EditorRuntimeManager::new(
            EditorRuntimeConfig::default(),
            Arc::clone(&drop_backend) as _,
        )
        .unwrap();
        let _ = temp_mgr.ensure_healthy().unwrap();
        assert!(drop_backend.metrics().running);
    }
    assert!(!drop_backend.metrics().running);
    assert_eq!(
        drop_backend.metrics().last_stop_reason.as_deref(),
        Some("manager_drop")
    );
}

// ---------------------------------------------------------------------------
// 7. Real LocalHeadlessEditorBackend Loopback Socket & Cross-Platform Subprocess Test
// ---------------------------------------------------------------------------

#[test]
fn local_headless_backend_binds_real_loopback_and_supervises_subprocess_lifecycle() {
    // 7a. Embedded-only mode binds a real ephemeral 127.0.0.1:<port> socket
    let embedded_backend = Arc::new(LocalHeadlessEditorBackend::embedded_only());
    let embedded_mgr = EditorRuntimeManager::new(
        EditorRuntimeConfig::default(),
        Arc::clone(&embedded_backend) as _,
    )
    .unwrap();
    let health = embedded_mgr.ensure_healthy().unwrap();
    assert_eq!(health.health, EditorRuntimeHealth::Healthy);
    assert_eq!(health.pid, None);
    let endpoint = health.bound_endpoint.as_deref().unwrap();
    let parsed_addr: SocketAddr = endpoint.parse().unwrap();
    assert!(parsed_addr.ip().is_loopback());
    assert_ne!(parsed_addr.port(), 0);
    let _ = embedded_mgr.shutdown_all_for_purge("embedded_done");
    assert_eq!(
        embedded_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );

    // 7b. Missing executable fails closed cleanly without leaving sockets bound
    let missing_backend = Arc::new(LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
        executable: Some(PathBuf::from("/nonexistent/veil-editor-missing-binary")),
        extra_args: Vec::new(),
        use_libreoffice_flags: false,
    }));
    let missing_mgr = EditorRuntimeManager::new(
        EditorRuntimeConfig {
            max_restarts: 1,
            restart_backoff_ms: 1,
            ..EditorRuntimeConfig::default()
        },
        missing_backend,
    )
    .unwrap();
    assert!(matches!(
        missing_mgr.ensure_healthy(),
        Err(DesktopError::Runtime(_))
    ));
    assert_eq!(
        missing_mgr.probe_health().health,
        EditorRuntimeHealth::Failed
    );

    // 7c. Real cross-platform benign subprocess spawn -> live health -> forced kill + reap
    let maybe_cmd: Option<(PathBuf, Vec<String>)> = {
        #[cfg(unix)]
        {
            ["/bin/sleep", "/usr/bin/sleep"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
                .map(|p| (p, vec!["30".to_owned()]))
        }
        #[cfg(windows)]
        {
            std::env::var_os("SYSTEMROOT")
                .map(PathBuf::from)
                .map(|root| root.join("System32").join("sort.exe"))
                .filter(|p| p.exists())
                .map(|p| (p, Vec::new()))
        }
    };

    if let Some((exe, args)) = maybe_cmd {
        let proc_backend = Arc::new(LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
            executable: Some(exe),
            extra_args: args,
            use_libreoffice_flags: false,
        }));
        let proc_mgr = EditorRuntimeManager::new(
            EditorRuntimeConfig::default(),
            Arc::clone(&proc_backend) as _,
        )
        .unwrap();

        let started = proc_mgr.ensure_healthy().unwrap();
        assert_eq!(started.health, EditorRuntimeHealth::Healthy);
        assert!(started.pid.is_some(), "expected real child PID");
        assert!(
            started
                .bound_endpoint
                .as_deref()
                .unwrap()
                .starts_with("sandbox-pipe://"),
            "external worker must use sandbox pipe endpoint with zero loopback TCP port"
        );

        // Live health probe confirms process is running
        let live = proc_mgr.probe_health();
        assert_eq!(live.health, EditorRuntimeHealth::Healthy);
        assert_eq!(live.pid, started.pid);

        // Forced teardown kills and reaps the child deterministically
        let summary = proc_mgr.shutdown_all_for_purge("subprocess_teardown");
        assert_eq!(summary.reason, "subprocess_teardown");
        let after = proc_mgr.probe_health();
        assert_eq!(after.health, EditorRuntimeHealth::Stopped);
        assert_eq!(after.pid, None);
        assert_eq!(after.bound_endpoint, None);
    }

    // 7d. Verify hardened LibreOffice CLI flags disable disk persistence, use ephemeral
    // `-env:UserInstallation=file://...`, and NEVER open unauthenticated loopback UNO TCP ports.
    let profile_uri = "file:///dev/shm/veil-lo-profile-verify";
    let lo_args = LocalHeadlessEditorBackend::build_libreoffice_args(profile_uri);
    assert!(lo_args.contains(&"--headless".to_owned()));
    assert!(lo_args.contains(&"--norestore".to_owned()));
    assert!(lo_args.contains(&"--nolockcheck".to_owned()));
    assert!(lo_args.contains(&"--nofirststartwizard".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_ENABLE_FILE_LOCKING=0".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_DISABLE_RECOVERY=1".to_owned()));
    assert!(lo_args.contains(&format!("-env:UserInstallation={profile_uri}")));
    assert!(
        !lo_args.iter().any(|a| a.contains("--accept=socket")),
        "unauthenticated loopback UNO TCP socket must never be emitted"
    );
}

// ---------------------------------------------------------------------------
// 8. Regression Tests for Concurrency, TOCTOU, Port Binding, & Account Switch
// ---------------------------------------------------------------------------

struct HookedStartBackend {
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    running: AtomicBool,
}

impl std::fmt::Debug for HookedStartBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookedStartBackend")
            .field("running", &self.running.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl HookedStartBackend {
    fn new(hook: impl FnOnce() + Send + 'static) -> Self {
        Self {
            hook: Mutex::new(Some(Box::new(hook))),
            running: AtomicBool::new(false),
        }
    }
}

impl EditorRuntimeBackend for HookedStartBackend {
    fn backend_kind(&self) -> &'static str {
        "hooked_toctou_test_backend"
    }

    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;
        self.running.store(true, Ordering::SeqCst);
        let maybe_hook = self.hook.lock().unwrap().take();
        if let Some(hook) = maybe_hook {
            hook();
        }
        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some("127.0.0.1:41999".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: "hooked backend started".to_owned(),
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        let running = self.running.load(Ordering::SeqCst);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: if running {
                EditorRuntimeHealth::Healthy
            } else {
                EditorRuntimeHealth::Stopped
            },
            bound_endpoint: running.then(|| "127.0.0.1:41999".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: if running { "running" } else { "stopped" }.to_owned(),
        }
    }

    fn stop(&self, _reason: &str) -> Result<(), DesktopError> {
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn open_session_toctou_lock_and_close_races_fail_closed_with_zero_stranded_plaintext() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice_cfg = harness.work_dir.path().join("alice_toctou_cfg");
    let alice_email = "alice.toctou@veil.test";
    let alice_pw = "AliceToctouPassword!2026";
    let alice_pass = "AliceToctouPassphrase!2026";
    let alice_dev = "dev_alice_toctou_01";
    let (alice_uid, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let ws = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "TOCTOU Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws["workspace_id"].as_str().unwrap().to_owned();
    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;

    let res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "sensitive.txt",
            "/sensitive.txt",
            b"TOCTOU_SENSITIVE_PLAINTEXT_SENTINEL",
        )
        .await;

    // Case A: `lock_session()` fires during Step 3 (`ensure_healthy` -> `backend.start()`).
    let desktop_state = Arc::new(harness.desktop_state(&alice_cfg));
    let state_for_lock = Arc::clone(&desktop_state);
    let lock_backend = Arc::new(HookedStartBackend::new(move || {
        let _ = state_for_lock.lock_session();
    }));
    let lock_mgr = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig::default(),
            Arc::clone(&lock_backend) as _,
        )
        .unwrap(),
    );
    let _hook = lock_mgr.attach_to_desktop_state(&desktop_state);

    harness.advance_totp_window();
    let login_code = harness.generate_totp_code(&alice_totp);
    let session = desktop_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(login_code)),
        })
        .await
        .unwrap();
    let doc = desktop_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let lock_race_res = lock_mgr.open_session(
        &desktop_state,
        EditorOpenSessionRequest {
            document_session_id: doc.document_session_id,
            expected_session_id: session.session_id,
            read_only: false,
        },
    );
    assert!(
        matches!(lock_race_res, Err(DesktopError::SessionLocked(_))),
        "expected SessionLocked when lock_session raced inside open_session, got {lock_race_res:?}"
    );
    assert_eq!(lock_mgr.active_session_count(), 0);
    assert_eq!(lock_mgr.probe_health().health, EditorRuntimeHealth::Stopped);
    assert!(!lock_backend.running.load(Ordering::SeqCst));

    // Case B: `close_document_session(doc_id)` fires during Step 3 (`backend.start()`).
    let desktop_state_b = Arc::new(harness.desktop_state(&alice_cfg));
    harness.advance_totp_window();
    let login_code_b = harness.generate_totp_code(&alice_totp);
    let session_b = desktop_state_b
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(login_code_b)),
        })
        .await
        .unwrap();
    let doc_b = desktop_state_b
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let state_for_close = Arc::clone(&desktop_state_b);
    let doc_b_id = doc_b.document_session_id;
    let close_backend = Arc::new(HookedStartBackend::new(move || {
        let _ = state_for_close.close_document_session(doc_b_id);
    }));
    let close_mgr = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig::default(),
            Arc::clone(&close_backend) as _,
        )
        .unwrap(),
    );
    let _hook_b = close_mgr.attach_to_desktop_state(&desktop_state_b);

    let close_race_res = close_mgr.open_session(
        &desktop_state_b,
        EditorOpenSessionRequest {
            document_session_id: doc_b_id,
            expected_session_id: session_b.session_id,
            read_only: false,
        },
    );
    assert!(
        matches!(close_race_res, Err(DesktopError::DocumentSessionNotFound(id)) if id == doc_b_id),
        "expected DocumentSessionNotFound when close_document_session raced inside open_session, got {close_race_res:?}"
    );
    assert_eq!(close_mgr.active_session_count(), 0);
}

fn find_benign_sleep_command() -> Option<(PathBuf, Vec<String>)> {
    #[cfg(unix)]
    {
        ["/bin/sleep", "/usr/bin/sleep"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .map(|p| (p, vec!["30".to_owned()]))
    }
    #[cfg(windows)]
    {
        std::env::var_os("SYSTEMROOT")
            .map(PathBuf::from)
            .map(|root| root.join("System32").join("sort.exe"))
            .filter(|p| p.exists())
            .map(|p| (p, Vec::new()))
    }
}

#[test]
fn concurrent_ensure_healthy_and_recovery_vs_purge_never_leak_or_resurrect_children() {
    // Part A: 4 concurrent threads calling `ensure_healthy()` on `LocalHeadlessEditorBackend`
    // with a real child process must spawn ONLY 1 child and leave ZERO live children after teardown.
    if let Some((exe, args)) = find_benign_sleep_command() {
        let backend = Arc::new(LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
            executable: Some(exe),
            extra_args: args,
            use_libreoffice_flags: false,
        }));
        let mgr = Arc::new(
            EditorRuntimeManager::new(EditorRuntimeConfig::default(), Arc::clone(&backend) as _)
                .unwrap(),
        );

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let mgr_c = Arc::clone(&mgr);
            let bar_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar_c.wait();
                mgr_c.ensure_healthy().unwrap()
            }));
        }
        let pids: Vec<u32> = handles
            .into_iter()
            .map(|h| h.join().unwrap().pid.expect("expected child PID"))
            .collect();
        let first_pid = pids[0];
        assert!(
            pids.iter().all(|&pid| pid == first_pid),
            "concurrent ensure_healthy() must serialize startup and share a single child PID, got {pids:?}"
        );

        let _ = mgr.shutdown_all_for_purge("concurrent_teardown");
        assert_eq!(mgr.probe_health().health, EditorRuntimeHealth::Stopped);
        assert_eq!(mgr.probe_health().pid, None);
        drop(mgr);
        drop(backend);

        #[cfg(target_os = "linux")]
        {
            // Verify `/proc/<pid>` is gone (reaped, zero leaked process).
            assert!(
                !Path::new(&format!("/proc/{first_pid}")).exists(),
                "child PID {first_pid} leaked after shutdown_all_for_purge + Drop"
            );
        }
    }

    // Part B: `shutdown_all_for_purge()` racing during crash recovery backoff aborts recovery
    // immediately (via Condvar), leaves runtime `Stopped`, and prevents worker resurrection.
    let sim_backend = Arc::new(SimulatedEditorBackend::new());
    let mgr = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig {
                max_restarts: 3,
                restart_backoff_ms: 800,
                ..EditorRuntimeConfig::default()
            },
            Arc::clone(&sim_backend) as _,
        )
        .unwrap(),
    );
    let _ = mgr.ensure_healthy().unwrap();
    sim_backend.inject_crash("segfault_before_purge");
    sim_backend.fail_next_starts(2);

    let mgr_bg = Arc::clone(&mgr);
    let recovery_thread = std::thread::spawn(move || mgr_bg.ensure_healthy());

    // Wait briefly until crash recovery enters backoff (`Recovering`).
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while mgr.probe_health().health != EditorRuntimeHealth::Recovering
        && Instant::now() < wait_deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    let purge_started = Instant::now();
    let _ = mgr.shutdown_all_for_purge("teardown_during_recovery");
    let recovery_res = recovery_thread.join().unwrap();
    let elapsed = purge_started.elapsed();

    assert!(
        matches!(recovery_res, Err(DesktopError::SessionLocked(_))),
        "expected recovery to abort with SessionLocked on teardown, got {recovery_res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "expected Condvar to wake recovery immediately (<500ms), took {elapsed:?}"
    );
    assert_eq!(mgr.probe_health().health, EditorRuntimeHealth::Stopped);
    assert!(!sim_backend.metrics().running);
}

#[test]
fn local_headless_backend_uses_sandbox_pipe_ephemeral_profile_and_kills_grandchild_tree() {
    if let Some((exe, args)) = find_benign_sleep_command() {
        // 1) `use_libreoffice_flags: false` external executable mode uses `sandbox-pipe://`
        //    with zero loopback TCP sockets bound.
        #[cfg(unix)]
        let first_exe = exe.clone();
        #[cfg(not(unix))]
        let first_exe = exe;
        let backend = Arc::new(LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
            executable: Some(first_exe),
            extra_args: args,
            use_libreoffice_flags: false,
        }));
        let mgr = Arc::new(
            EditorRuntimeManager::new(EditorRuntimeConfig::default(), Arc::clone(&backend) as _)
                .unwrap(),
        );
        let started = mgr.ensure_healthy().unwrap();
        assert_eq!(started.health, EditorRuntimeHealth::Healthy);
        let ep = started.bound_endpoint.as_deref().unwrap();
        assert!(
            ep.starts_with("sandbox-pipe://"),
            "external headless worker must not bind loopback TCP port; got `{ep}`"
        );
        let _ = mgr.shutdown_all_for_purge("sandbox_pipe_check_done");

        // 2) `use_libreoffice_flags: true` mode on Unix: verify `-env:UserInstallation=file://...`,
        //    ZERO `--accept=socket`, hardened `user/registrymodifications.xcu`, grandchild process
        //    termination on teardown, and complete ephemeral profile removal after teardown.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let tmp_dir = tempfile::tempdir().unwrap();
            let args_log = tmp_dir.path().join("argv.log");
            let home_log = tmp_dir.path().join("home.log");
            let grandchild_pid_file = tmp_dir.path().join("grandchild.pid");
            let script_path = tmp_dir.path().join("mock_soffice.sh");
            fs::write(
                &script_path,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s' \"$HOME\" > '{}'\n{} 30 & echo $! > '{}'\nexec {} 30\n",
                    args_log.display(),
                    home_log.display(),
                    exe.display(),
                    grandchild_pid_file.display(),
                    exe.display(),
                ),
            )
            .unwrap();
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

            let lo_backend = Arc::new(LocalHeadlessEditorBackend::new(LocalHeadlessEditorConfig {
                executable: Some(script_path),
                extra_args: Vec::new(),
                use_libreoffice_flags: true,
            }));
            let lo_mgr = EditorRuntimeManager::new(
                EditorRuntimeConfig::default(),
                Arc::clone(&lo_backend) as _,
            )
            .unwrap();
            let lo_started = lo_mgr.ensure_healthy().unwrap();
            assert_eq!(lo_started.health, EditorRuntimeHealth::Healthy);
            assert!(
                lo_started
                    .bound_endpoint
                    .as_deref()
                    .unwrap()
                    .starts_with("sandbox-pipe://")
            );

            // Wait for mock soffice script to record argv, HOME, and grandchild PID.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut grandchild_pid = None;
            while std::time::Instant::now() < deadline {
                if let Ok(raw) = fs::read_to_string(&grandchild_pid_file)
                    && let Ok(pid) = raw.trim().parse::<u32>()
                    && pid > 1
                {
                    grandchild_pid = Some(pid);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let grandchild_pid = grandchild_pid.expect("mock soffice must spawn grandchild");

            let recorded_args = fs::read_to_string(&args_log).unwrap();
            assert!(
                !recorded_args.contains("--accept=socket"),
                "loopback UNO TCP socket flag must never be passed: {recorded_args}"
            );
            assert!(
                recorded_args.contains("-env:UserInstallation=file:///"),
                "ephemeral UserInstallation file:// URI must be passed: {recorded_args}"
            );
            let profile_home = PathBuf::from(fs::read_to_string(&home_log).unwrap().trim());
            assert!(
                profile_home
                    .join("user")
                    .join("registrymodifications.xcu")
                    .is_file(),
                "hardened registrymodifications.xcu must be seeded inside ephemeral profile"
            );

            // Teardown must kill both child AND grandchild AND delete the ephemeral profile.
            let _ = lo_mgr.shutdown_all_for_purge("lo_teardown_verified");

            assert!(
                !profile_home.exists(),
                "ephemeral LibreOffice profile `{}` must be wiped and removed on teardown",
                profile_home.display()
            );

            // Verify grandchild PID is no longer alive.
            let mut grandchild_dead = false;
            for _ in 0..40 {
                let alive = std::process::Command::new("/bin/sh")
                    .args(["-c", &format!("kill -0 {grandchild_pid}")])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if !alive {
                    grandchild_dead = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            assert!(
                grandchild_dead,
                "grandchild PID {grandchild_pid} must be terminated on teardown"
            );
        }
    }
}

#[tokio::test]
async fn direct_login_account_switch_purges_and_stops_prior_user_editor_backend() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_switch_cfg");
    let bob_cfg = harness.work_dir.path().join("bob_switch_cfg");
    let alice_email = "alice.switch@veil.test";
    let alice_pw = "AliceSwitchPassword!2026";
    let alice_pass = "AliceSwitchPassphrase!2026";
    let alice_dev = "dev_alice_switch_01";

    let bob_email = "bob.switch@veil.test";
    let bob_pw = "BobSwitchPassword!2026";
    let bob_pass = "BobSwitchPassphrase!2026";
    let bob_dev = "dev_bob_switch_01";

    let (alice_uid, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let (_bob_uid, bob_totp) = harness
        .provision_user(&bob_cfg, bob_email, bob_pw, bob_dev, bob_pass)
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let ws = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Switch Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws["workspace_id"].as_str().unwrap().to_owned();
    harness
        .assign_role(&mut admin, &workspace_id, &alice_uid, "owner")
        .await;

    let res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &workspace_id,
            alice_pass,
            &alice_totp,
            "alice_notes.txt",
            "/alice_notes.txt",
            b"ALICE_CONFIDENTIAL_NOTES_SWITCH_TEST",
        )
        .await;

    // Shared DesktopAppState + EditorRuntimeManager attached via session_purge_registry.
    let shared_state = Arc::new(harness.desktop_state(&alice_cfg));
    let sim_backend = Arc::new(SimulatedEditorBackend::new());
    let editor_mgr = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig::default(),
            Arc::clone(&sim_backend) as _,
        )
        .unwrap(),
    );
    let _hook = editor_mgr.attach_to_desktop_state(&shared_state);

    // 1) Alice logs in, opens editable `.txt` doc, and starts the editor backend.
    harness.advance_totp_window();
    let alice_code = harness.generate_totp_code(&alice_totp);
    let alice_sess = shared_state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: Some(SecretText::new(alice_code)),
        })
        .await
        .unwrap();
    let alice_doc = shared_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = editor_mgr
        .open_session(
            &shared_state,
            EditorOpenSessionRequest {
                document_session_id: alice_doc.document_session_id,
                expected_session_id: alice_sess.session_id,
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(editor_mgr.active_session_count(), 1);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Healthy
    );
    assert!(sim_backend.metrics().running);

    // 2) Bob calls `login()` DIRECTLY without an intervening `lock_session()` or `logout()`.
    harness.advance_totp_window();
    let bob_code = harness.generate_totp_code(&bob_totp);
    let bob_sess = shared_state
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_pw),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();

    // Verify Alice's editor session is purged AND Alice's editor backend is immediately Stopped,
    // while Bob's newly authenticated session remains live and unpurged.
    assert_eq!(bob_sess.status, SessionLifecycleStatus::Authenticated);
    assert_eq!(
        shared_state.session_state().status,
        SessionLifecycleStatus::Authenticated
    );
    assert_eq!(editor_mgr.active_session_count(), 0);
    assert_eq!(
        editor_mgr.probe_health().health,
        EditorRuntimeHealth::Stopped
    );
    assert!(!sim_backend.metrics().running);
    assert!(matches!(
        editor_mgr.get_buffer(&shared_state, alice_doc.document_session_id),
        Err(DesktopError::DocumentSessionNotFound(_))
    ));
}

struct HealthProbeTeardownBackend {
    running: AtomicBool,
    degraded_once: AtomicBool,
    start_calls: AtomicUsize,
    stop_calls: AtomicUsize,
    on_degraded_probe: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for HealthProbeTeardownBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthProbeTeardownBackend")
            .field("running", &self.running.load(Ordering::SeqCst))
            .field("start_calls", &self.start_calls.load(Ordering::SeqCst))
            .field("stop_calls", &self.stop_calls.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl HealthProbeTeardownBackend {
    fn new(on_degraded_probe: impl FnOnce() + Send + 'static) -> Self {
        Self {
            running: AtomicBool::new(false),
            degraded_once: AtomicBool::new(true),
            start_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
            on_degraded_probe: Mutex::new(Some(Box::new(on_degraded_probe))),
        }
    }
}

impl EditorRuntimeBackend for HealthProbeTeardownBackend {
    fn backend_kind(&self) -> &'static str {
        "health_probe_teardown_test_backend"
    }

    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some("127.0.0.1:41998".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: "started".to_owned(),
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        if self.degraded_once.swap(false, Ordering::SeqCst) {
            if let Some(cb) = self.on_degraded_probe.lock().unwrap().take() {
                cb();
            }
            return EditorBackendStatus {
                backend_kind: self.backend_kind().to_owned(),
                health: EditorRuntimeHealth::Degraded,
                bound_endpoint: Some("127.0.0.1:41998".to_owned()),
                pid: None,
                external_network_disabled: true,
                detail: "simulated degraded probe during teardown".to_owned(),
            };
        }
        let running = self.running.load(Ordering::SeqCst);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: if running {
                EditorRuntimeHealth::Healthy
            } else {
                EditorRuntimeHealth::Stopped
            },
            bound_endpoint: running.then(|| "127.0.0.1:41998".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: if running { "running" } else { "stopped" }.to_owned(),
        }
    }

    fn stop(&self, _reason: &str) -> Result<(), DesktopError> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Debug)]
struct LifecycleGateBackend {
    running: AtomicBool,
    probe_seq: AtomicUsize,
    start_calls: AtomicUsize,
    stop_calls: AtomicUsize,
    t1_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    t1_release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    t2_probed_tx: Mutex<Option<mpsc::Sender<()>>>,
}

impl EditorRuntimeBackend for LifecycleGateBackend {
    fn backend_kind(&self) -> &'static str {
        "lifecycle_gate_teardown_backend"
    }

    fn start(&self, config: &EditorRuntimeConfig) -> Result<EditorBackendStatus, DesktopError> {
        config.validate()?;
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: EditorRuntimeHealth::Healthy,
            bound_endpoint: Some("127.0.0.1:41997".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: "started".to_owned(),
        })
    }

    fn health_check(&self) -> EditorBackendStatus {
        let seq = self.probe_seq.fetch_add(1, Ordering::SeqCst);
        if seq == 0 {
            if let Some(tx) = self.t1_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.t1_release_rx.lock().unwrap().take() {
                let _ = rx.recv();
            }
            return EditorBackendStatus {
                backend_kind: self.backend_kind().to_owned(),
                health: EditorRuntimeHealth::Degraded,
                bound_endpoint: None,
                pid: None,
                external_network_disabled: true,
                detail: "degraded probe #1".to_owned(),
            };
        }
        if seq == 1 {
            if let Some(tx) = self.t2_probed_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            return EditorBackendStatus {
                backend_kind: self.backend_kind().to_owned(),
                health: EditorRuntimeHealth::Degraded,
                bound_endpoint: None,
                pid: None,
                external_network_disabled: true,
                detail: "degraded probe #2".to_owned(),
            };
        }
        let running = self.running.load(Ordering::SeqCst);
        EditorBackendStatus {
            backend_kind: self.backend_kind().to_owned(),
            health: if running {
                EditorRuntimeHealth::Healthy
            } else {
                EditorRuntimeHealth::Stopped
            },
            bound_endpoint: running.then(|| "127.0.0.1:41997".to_owned()),
            pid: None,
            external_network_disabled: true,
            detail: if running { "running" } else { "stopped" }.to_owned(),
        }
    }

    fn stop(&self, _reason: &str) -> Result<(), DesktopError> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn health_status_teardown_race_does_not_resurrect_stopped_worker() {
    // Case A: `shutdown_all_for_purge()` fires synchronously inside `health_check()` right
    // before the probe returns `Degraded`. `health_status()` must not start/resurrect a worker.
    let manager_slot: Arc<Mutex<Option<Arc<EditorRuntimeManager>>>> = Arc::new(Mutex::new(None));
    let slot_for_cb = Arc::clone(&manager_slot);
    let backend_a = Arc::new(HealthProbeTeardownBackend::new(move || {
        let mgr = slot_for_cb.lock().unwrap().clone().unwrap();
        let _ = mgr.shutdown_all_for_purge("teardown_during_health_probe");
    }));
    let mgr_a = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig {
                restart_backoff_ms: 1,
                ..EditorRuntimeConfig::default()
            },
            Arc::clone(&backend_a) as _,
        )
        .unwrap(),
    );
    *manager_slot.lock().unwrap() = Some(Arc::clone(&mgr_a));

    let health_a = mgr_a.health_status().unwrap();
    assert_eq!(health_a.health, EditorRuntimeHealth::Stopped);
    assert_eq!(
        health_a.last_teardown_reason.as_deref(),
        Some("teardown_during_health_probe")
    );
    assert_eq!(
        backend_a.start_calls.load(Ordering::SeqCst),
        0,
        "health_status() must not resurrect a worker after teardown during probe"
    );
    assert!(backend_a.stop_calls.load(Ordering::SeqCst) >= 1);
    assert!(!backend_a.running.load(Ordering::SeqCst));
    assert_eq!(mgr_a.probe_health().health, EditorRuntimeHealth::Stopped);
    *manager_slot.lock().unwrap() = None;

    // Case B: `probe_health_with_epoch()` observes `Degraded` (capturing pre-teardown epoch)
    // and enters `ensure_healthy_internal(start_epoch, None)` while `shutdown_all_for_purge()`
    // fires before recovery executes. Neither caller may start/resurrect a worker.
    let (t1_entered_tx, t1_entered_rx) = mpsc::channel();
    let (t1_release_tx, t1_release_rx) = mpsc::channel();
    let (t2_probed_tx, t2_probed_rx) = mpsc::channel();
    let backend_b = Arc::new(LifecycleGateBackend {
        running: AtomicBool::new(false),
        probe_seq: AtomicUsize::new(0),
        start_calls: AtomicUsize::new(0),
        stop_calls: AtomicUsize::new(0),
        t1_entered_tx: Mutex::new(Some(t1_entered_tx)),
        t1_release_rx: Mutex::new(Some(t1_release_rx)),
        t2_probed_tx: Mutex::new(Some(t2_probed_tx)),
    });
    let mgr_b = Arc::new(
        EditorRuntimeManager::new(
            EditorRuntimeConfig {
                restart_backoff_ms: 1,
                ..EditorRuntimeConfig::default()
            },
            Arc::clone(&backend_b) as _,
        )
        .unwrap(),
    );

    let mgr_b_t1 = Arc::clone(&mgr_b);
    let t1 = std::thread::spawn(move || mgr_b_t1.ensure_healthy());
    t1_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread 1 should enter ensure_healthy lifecycle section");

    let mgr_b_t2 = Arc::clone(&mgr_b);
    let t2 = std::thread::spawn(move || mgr_b_t2.health_status());
    t2_probed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("thread 2 should observe Degraded in probe_health_with_epoch");

    // Allow thread 2 to finish updating `inner` to Degraded and park on `lifecycle_lock`
    // inside `ensure_healthy_internal(start_epoch, None)`.
    std::thread::sleep(Duration::from_millis(15));

    let teardown_b = mgr_b.shutdown_all_for_purge("teardown_before_health_recovery");
    assert_eq!(teardown_b.reason, "teardown_before_health_recovery");
    let _ = t1_release_tx.send(());

    let t1_res = t1.join().unwrap();
    let t2_res = t2.join().unwrap().unwrap();

    assert!(
        matches!(t1_res, Err(DesktopError::SessionLocked(_))),
        "expected ensure_healthy() to abort on teardown, got {t1_res:?}"
    );
    assert_eq!(t2_res.health, EditorRuntimeHealth::Stopped);
    assert_eq!(
        t2_res.last_teardown_reason.as_deref(),
        Some("teardown_before_health_recovery")
    );
    assert_eq!(
        backend_b.start_calls.load(Ordering::SeqCst),
        0,
        "health_status() must pass pre-probe start_epoch and never resurrect a stopped worker"
    );
    assert!(!backend_b.running.load(Ordering::SeqCst));
    assert_eq!(mgr_b.probe_health().health, EditorRuntimeHealth::Stopped);

    // Case C: Tight concurrent race between `health_status()` observing `Degraded` and a
    // peer thread invoking `shutdown_all_for_purge()` right as `health_check()` returns.
    for _ in 0..32 {
        let barrier = Arc::new(Barrier::new(2));
        let bar_probe = Arc::clone(&barrier);
        let backend_c = Arc::new(HealthProbeTeardownBackend::new(move || {
            bar_probe.wait();
        }));
        let mgr_c = Arc::new(
            EditorRuntimeManager::new(
                EditorRuntimeConfig {
                    restart_backoff_ms: 1,
                    ..EditorRuntimeConfig::default()
                },
                Arc::clone(&backend_c) as _,
            )
            .unwrap(),
        );
        let mgr_c_bg = Arc::clone(&mgr_c);
        let bar_purge = Arc::clone(&barrier);
        let purge_thread = std::thread::spawn(move || {
            bar_purge.wait();
            mgr_c_bg.shutdown_all_for_purge("concurrent_health_teardown")
        });

        let _ = mgr_c.health_status().unwrap();
        let _ = purge_thread.join().unwrap();

        assert_eq!(mgr_c.probe_health().health, EditorRuntimeHealth::Stopped);
        assert!(
            !backend_c.running.load(Ordering::SeqCst),
            "concurrent health_status() vs shutdown_all_for_purge() left a resurrected worker running"
        );
    }
}

#[tokio::test]
async fn editor_runtime_enforces_mandatory_watermark_and_fail_closed_across_open_get_and_edit() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_wm_ed_cfg");
    let alice_email = "alice.wm.editor@veil.test";
    let alice_pw = "AliceWmEdPassword!2026";
    let alice_pass = "AliceWmEdPassphrase!2026";
    let alice_dev = "dev_alice_wm_ed_01";

    let (alice_id, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut create_stdin = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Watermark_Editor_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_stdin,
        )
        .await;

    // Install mandatory watermark ABAC policy rule for Editable mode.
    harness.advance_totp_window();
    let admin_code = harness.generate_totp_code(&admin.totp_secret);
    let step: Value = harness
        .http
        .post(harness.url("/v1/auth/totp/verify"))
        .bearer_auth(&admin.access_token)
        .json(&json!({ "code": admin_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let step_up = step["step_up_token"].as_str().unwrap();
    let rule_resp = harness
        .http
        .post(harness.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": { "type": "always" },
            "capabilities": {
                "access_mode": "editable",
                "watermark_required": true,
                "watermark_label": "EDIT-STRICT",
                "max_session_ttl_secs": 120
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    let res_id = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "notes.txt",
            "/Team/notes.txt",
            b"Initial confidential editable notes.",
        )
        .await;

    let desktop = Arc::new(harness.desktop_state(&alice_cfg));
    let mgr = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _hook = mgr.attach_to_desktop_state(&desktop);

    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let login_totp = harness.generate_totp_code(&alice_totp);
    let sess = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(login_totp),
        })
        .await
        .unwrap();
    let session_id = sess.session_id.unwrap();

    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc.watermark_required);
    let doc_id = doc.document_session_id;

    // 1. Calling open_session BEFORE build_document_watermark_spec MUST fail closed!
    let unverified_err = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap_err();
    assert!(
        matches!(unverified_err, DesktopError::SecurityPolicyViolation(_)),
        "expected SecurityPolicyViolation before watermark verification, got {unverified_err:?}"
    );
    assert_eq!(mgr.active_session_count(), 0);

    // 2. Verify watermark -> open_session, get_buffer, and apply_edit ALL succeed!
    let spec = desktop
        .watermark_state()
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(spec.server_verified);

    let buf = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(buf.document_session_id, doc_id);
    assert!(mgr.get_buffer(&desktop, doc_id).is_ok());
    let edited = mgr
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Updated verified notes.".to_owned(),
                },
            },
        )
        .unwrap();
    assert_eq!(edited.revision, 2);

    // 3. Latching fail-closed immediately blocks get_buffer, apply_edit, AND snapshot_plaintext_bytes!
    desktop
        .watermark_state()
        .mark_document_fail_closed(doc_id, "runtime_dom_tamper");
    assert!(matches!(
        mgr.get_buffer(&desktop, doc_id),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        mgr.apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Should be rejected.".to_owned(),
                },
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        mgr.snapshot_plaintext_bytes(&desktop, doc_id),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        mgr.snapshot_plaintext_bytes_with_revision(&desktop, doc_id, Some(session_id)),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
}

#[tokio::test]
async fn expired_access_token_and_capability_claim_purge_and_fail_closed_in_editor_runtime() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_exp_cfg");
    let alice_email = "alice.expiry@veil.test";
    let alice_pw = "AliceExpiryPassword!2026";
    let alice_pass = "AliceExpiryPassphrase!2026";
    let alice_dev = "dev_alice_exp_01";

    let (alice_id, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut create_stdin = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Expiry_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_stdin,
        )
        .await;

    let res_1 = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "doc1.txt",
            "/Team/doc1.txt",
            b"Doc 1 plaintext",
        )
        .await;
    let res_2 = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "doc2.txt",
            "/Team/doc2.txt",
            b"Doc 2 plaintext",
        )
        .await;

    let desktop = Arc::new(harness.desktop_state(&alice_cfg));
    let mgr = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _hook = mgr.attach_to_desktop_state(&desktop);

    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let totp1 = harness.generate_totp_code(&alice_totp);
    let sess = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp1),
        })
        .await
        .unwrap();
    let session_id = sess.session_id.unwrap();

    // Open doc1 and doc2 (capability claim TTL is 180s; access token TTL is 3600s).
    let doc1 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_1.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_2.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc1.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc2.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 2);
    assert_eq!(mgr.active_session_count(), 2);

    // Part A: Advance clock +200s -> capability claims expired, access token STILL valid!
    harness.clock.advance_secs(200);

    // verify_authenticated_session_continuity purges ONLY doc1 and leaves session Authenticated + doc2 open.
    let cont_err = desktop
        .verify_authenticated_session_continuity(session_id, Some(doc1.document_session_id))
        .unwrap_err();
    assert!(matches!(cont_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(desktop.open_document_session_count(), 1);
    assert_eq!(mgr.active_session_count(), 1);

    // Calling session_state() enforces claim_expires_at proactively, pruning & purging expired doc2
    // while keeping the non-expired session Authenticated.
    let post_prune_state = desktop.session_state();
    assert_eq!(
        post_prune_state.status,
        SessionLifecycleStatus::Authenticated
    );
    assert_eq!(post_prune_state.open_document_sessions.len(), 0);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(mgr.active_session_count(), 0);

    // Open a fresh doc2b, expire its claim, and prove with_editable_document_plaintext purges it directly.
    let doc2b = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_2.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc2b.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    harness.clock.advance_secs(200);
    let pt_err = desktop
        .with_editable_document_plaintext(
            doc2b.document_session_id,
            Some(session_id),
            |_, _| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(pt_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Authenticated
    );
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(mgr.active_session_count(), 0);

    // Part B: Refresh TOTP step-up, open a fresh doc3, then advance clock +4000s past access_expires_at!
    harness.advance_totp_window();
    let _ = desktop
        .verify_totp(veil_desktop::VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();
    let doc3 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_1.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc3.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 1);
    assert_eq!(mgr.active_session_count(), 1);

    harness.clock.advance_secs(4000);
    let expired_session_err = desktop
        .verify_authenticated_session_continuity(session_id, Some(doc3.document_session_id))
        .unwrap_err();
    assert!(matches!(
        expired_session_err,
        DesktopError::SessionLocked(_)
    ));
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Locked
    );
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(mgr.active_session_count(), 0);

    // Re-login and verify with_editable_document_plaintext also locks & purges on access token expiry.
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let totp2 = harness.generate_totp_code(&alice_totp);
    let sess2 = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp2),
        })
        .await
        .unwrap();
    let relogin_session_id = sess2.session_id.unwrap();
    let doc4 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_1,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc4.document_session_id,
                expected_session_id: Some(relogin_session_id),
                read_only: false,
            },
        )
        .unwrap();

    harness.clock.advance_secs(4000);
    let pt_expired_err = desktop
        .with_editable_document_plaintext(
            doc4.document_session_id,
            Some(relogin_session_id),
            |_, _| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(pt_expired_err, DesktopError::SessionLocked(_)));
    assert_eq!(
        desktop.session_state().status,
        SessionLifecycleStatus::Locked
    );
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(mgr.active_session_count(), 0);
}

#[tokio::test]
async fn strict_sandbox_posture_fails_closed_and_deflate_docx_preserves_formatting_e2e() {
    use std::io::Write as _;
    use veil_sandbox::SandboxExecutor as _;

    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_prc_cfg");
    let alice_email = "alice-prc@veil.local";
    let alice_pw = "AlicePass!91";
    let alice_pass = "AliceStrictSandbox!91";
    let alice_dev = "dev_alice_pr_c";

    let (alice_id, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut create_stdin = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "PrC_Workspace",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_stdin,
        )
        .await;

    // Build a real Deflate-compressed (Method 8) `.docx` containing styles, theme, media,
    // styled `<w:pPr>`/`<w:rPr>`, and `<w:sectPr>`.
    let styles_xml = b"<w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:style w:type=\"paragraph\" w:styleId=\"Heading1\"/></w:styles>";
    let theme_xml = b"<a:theme xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" name=\"ExecutiveTheme\"/>";
    let media_png = b"\x89PNG\r\n\x1a\nVEIL_LOGO_BYTES";
    let doc_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">",
        "<w:body>",
        "<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t>Original Heading</w:t></w:r></w:p>",
        "<w:p><w:r><w:rPr><w:i/></w:rPr><w:t>Preserved Body</w:t></w:r></w:p>",
        "<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
        "</w:body></w:document>"
    );

    let deflate_docx_bytes = {
        let entries: &[(&str, &[u8])] = &[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/styles.xml", styles_xml),
            ("word/theme/theme1.xml", theme_xml),
            ("word/media/image1.png", media_png),
        ];
        let mut out = Vec::new();
        let mut cd = Vec::new();
        let count = u16::try_from(entries.len()).unwrap();
        for &(name, raw) in entries {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(raw).unwrap();
            let comp = enc.finish().unwrap();
            let crc = crc32fast::hash(raw);
            let comp_len = u32::try_from(comp.len()).unwrap();
            let uncomp_len = u32::try_from(raw.len()).unwrap();
            let name_len = u16::try_from(name.len()).unwrap();
            let offset = u32::try_from(out.len()).unwrap();

            out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes()); // Deflate method 8
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);

            cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&comp_len.to_le_bytes());
            cd.extend_from_slice(&uncomp_len.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = u32::try_from(out.len()).unwrap();
        let cd_size = u32::try_from(cd.len()).unwrap();
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    };

    let res_docx = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "board-deflate.docx",
            "/reports/board-deflate.docx",
            &deflate_docx_bytes,
        )
        .await;

    let desktop = Arc::new(harness.desktop_state(&alice_cfg));
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let totp = harness.generate_totp_code(&alice_totp);
    let sess = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp),
        })
        .await
        .unwrap();
    let session_id = sess.session_id.unwrap();

    // 1. Inspect unified security posture DTO (non-secret, honest host posture).
    let posture = desktop.security_posture();
    assert!(posture.csp_enforced);
    assert!(posture.sandbox_compliant);
    assert!(posture.sandbox_capabilities.anonymous_memory_pipe);

    // 2. Attach StrictFailClosed posture with unavailable OS sandbox -> document open &
    //    LocalHeadlessEditorBackend start MUST both fail closed.
    let unavailable_posture = veil_sandbox::SandboxHostPosture {
        platform: veil_sandbox::SandboxPlatform::current(),
        os_sandbox_available: false,
        active_tier: veil_sandbox::SandboxConfinementTier::OsPipeOnly,
        active_executor_name: "os-anonymous-pipe".to_owned(),
        capabilities: veil_sandbox::OsPipeSandboxExecutor::new().capabilities(),
        hardware_attestation: veil_sandbox::HardwareAttestationReport {
            posture: veil_sandbox::HardwareIsolationPosture::SoftwareOnly,
            verified: false,
            platform: std::env::consts::OS.to_owned(),
            key_algorithm: "x25519".to_owned(),
            details: "simulated unavailable OS sandbox".to_owned(),
        },
        details: "native OS sandbox disabled for strict test".to_owned(),
    };
    let strict_denied = Arc::new(
        veil_desktop::SandboxPostureManager::with_posture_and_executor(
            veil_desktop::SandboxSecurityConfig {
                enforcement: veil_sandbox::SandboxEnforcementMode::StrictFailClosed,
            },
            unavailable_posture,
            None,
        ),
    );
    desktop.attach_sandbox_posture(Arc::clone(&strict_denied));
    let strict_dto = desktop.security_posture();
    assert!(!strict_dto.sandbox_compliant);
    assert!(strict_dto.sandbox_denial_reason.is_some());

    let denied_open = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_docx.clone(),
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        denied_open,
        DesktopError::SecurityPolicyViolation(_)
    ));

    let strict_backend = LocalHeadlessEditorBackend::with_sandbox_posture(
        LocalHeadlessEditorConfig::default(),
        Arc::clone(&strict_denied),
    );
    assert!(matches!(
        strict_backend.start(&EditorRuntimeConfig::default()),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 3. Restore compliant posture and open/edit the real Deflate `.docx`, verifying
    //    formatting & untouched archive entries survive round-trip editing in memory.
    desktop.attach_sandbox_posture(Arc::new(veil_desktop::SandboxPostureManager::new(
        veil_desktop::SandboxSecurityConfig::default(),
    )));
    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_docx,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let mgr = Arc::new(
        EditorRuntimeManager::new_with_sandbox_posture(desktop.sandbox_posture_manager()).unwrap(),
    );
    let opened = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(
        opened.content,
        EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["Original Heading".to_owned(), "Preserved Body".to_owned(),],
        })
    );

    let edited = mgr
        .apply_edit(
            &desktop,
            EditorApplyEditRequest {
                document_session_id: doc.document_session_id,
                operation: EditorEditOperation::SetDocxParagraphs {
                    paragraphs: vec!["Revised Heading".to_owned(), "Preserved Body".to_owned()],
                },
            },
        )
        .unwrap();
    assert_eq!(edited.revision, 2);

    let (saved_bytes, _rev, _owner) = mgr
        .snapshot_plaintext_bytes_with_revision(&desktop, doc.document_session_id, Some(session_id))
        .unwrap();
    // Re-parse edited Deflate `.docx` and verify styles/theme/media/formatting survived!
    let reparsed = parse_document_bytes(EditableDocumentFormat::Docx, &saved_bytes).unwrap();
    assert_eq!(
        reparsed,
        EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["Revised Heading".to_owned(), "Preserved Body".to_owned()],
        })
    );
    // Verify the edited ZIP archive still contains untouched entries (`word/styles.xml`,
    // `word/theme/theme1.xml`, `word/media/image1.png`) in its central directory!
    assert!(saved_bytes.windows(15).any(|w| w == b"word/styles.xml"));
    assert!(
        saved_bytes
            .windows(21)
            .any(|w| w == b"word/theme/theme1.xml")
    );
    assert!(
        saved_bytes
            .windows(21)
            .any(|w| w == b"word/media/image1.png")
    );

    let _ = mgr.shutdown_all_for_purge("test_complete");
}

#[tokio::test]
async fn editor_runtime_attach_hooks_teardown_fail_closed_on_display_loss_and_watermark_tamper() {
    let harness = EditorTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_attach_hooks_cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_email = "alice-attach-hooks@veil.test";
    let alice_pw = "AliceAttachHooks!99";
    let alice_dev = "dev_attach_hooks_1";
    let alice_pass = "AliceKeystoreAttach!99";

    let (alice_id, alice_totp) = harness
        .provision_user(&alice_cfg, alice_email, alice_pw, alice_dev, alice_pass)
        .await;
    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut create_stdin = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "AttachHooksWS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_stdin,
        )
        .await;

    let res_1 = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "doc1.txt",
            "/Team/doc1.txt",
            b"Watermark tamper target",
        )
        .await;
    let res_2 = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "doc2.txt",
            "/Team/doc2.txt",
            b"Display loss target",
        )
        .await;

    let desktop = Arc::new(harness.desktop_state(&alice_cfg));
    let mgr = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _hook = mgr.attach_to_desktop_state(&desktop);

    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_pw),
            totp_code: None,
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let totp_code = harness.generate_totp_code(&alice_totp);
    let sess = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp_code),
        })
        .await
        .unwrap();
    let session_id = sess.session_id.unwrap();

    let doc1 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_1,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_2,
            device_id: Some(alice_dev.to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc1.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    let _ = mgr
        .open_session(
            &desktop,
            EditorOpenSessionRequest {
                document_session_id: doc2.document_session_id,
                expected_session_id: Some(session_id),
                read_only: false,
            },
        )
        .unwrap();
    assert_eq!(mgr.active_session_count(), 2);

    // 1. Watermark fail-closed tamper hook must immediately close & zeroize ONLY `doc1`
    //    in `EditorRuntimeManager` while keeping `doc2` open.
    desktop
        .watermark_state()
        .mark_document_fail_closed(doc1.document_session_id, "canvas_overlay_removed");
    assert_eq!(
        mgr.active_session_count(),
        1,
        "watermark fail-closed hook MUST immediately tear down doc1 in EditorRuntimeManager"
    );
    assert!(
        matches!(
            mgr.close_session(doc1.document_session_id),
            Err(DesktopError::DocumentSessionNotFound(_))
        ),
        "doc1 must already have been closed by watermark fail-closed hook"
    );

    // 2. Display-capture protection loss hook (`purge_documents_for_display_protection_loss`)
    //    must immediately tear down all remaining editor sessions (`doc2`) while keeping
    //    the desktop session authenticated (not logged out).
    let loss_summary = desktop.purge_documents_for_display_protection_loss();
    assert!(loss_summary.purged_secret_targets >= 1);
    assert_eq!(
        mgr.active_session_count(),
        0,
        "display-protection loss hook MUST tear down all remaining EditorRuntimeManager sessions"
    );
    assert_eq!(desktop.open_document_session_count(), 0);
}
