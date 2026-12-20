//! End-to-end integration tests for the View-Only PDF/Image Binary IPC Renderer
//! and DLP Zero-Write Purge Lifecycle (Issues #40, #41; HLR §6, §7).
//!
//! Verifies:
//! - Live `veil-server` + `DesktopAppState` + `ViewerState` + instrumenting
//!   `SpyStorageBackend` wrapping `NextcloudSyncBackend`.
//! - Raw binary Tauri IPC delivery (`tauri::ipc::Response` -> `InvokeResponseBody::Raw`,
//!   NEVER JSON/Base64) for `.pdf`, `.png`, `.jpg`, and `.webp`.
//! - Strict rejection of unsupported formats (`.docx`, `.txt`, `.html`, `.svg`) and
//!   spoofed magic bytes (`.pdf` containing HTML, `.png` containing non-PNG bytes).
//! - Active session enforcement (`Unauthenticated`, `PendingTotp`, `Locked`,
//!   mismatched `expected_session_id`, expired capability claim).
//! - Deterministic `PurgeRegistry` hook cleanup of `ViewerState` on
//!   `close_view_only_document`, `lock_session`, `logout`, `purge_all_for_window_close`,
//!   and `purge_all_for_app_exit`.
//! - ZERO filesystem writes and ZERO `StorageBackend` put/delete/sync events on
//!   view-only render and close.
//! - Untouched hardened CSP & capability validation (`validate_embedded_security_configs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tauri::ipc::{InvokeResponseBody, IpcResponse as _};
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
    DesktopAppState, DesktopError, DesktopRuntimeConfig, GetDocumentWatermarkSpecRequest,
    LoginRequest, OpenDocumentSessionRequest, ReportWatermarkFailClosedRequest, VerifyTotpRequest,
    ViewOnlyDlpPolicyDto, ViewOnlyDocumentRequest, ViewOnlyFormat, ViewerState, WatermarkState,
    attach_viewer_purge_hook, close_view_only_document_inner, fetch_view_only_payload_inner,
    open_view_only_descriptor_inner, report_watermark_fail_closed_inner,
    validate_embedded_security_configs,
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

const BOOTSTRAP_SECRET: &str = "veil-viewer-dlp-it-bootstrap-2026";

/// Minimal valid 2-page PDF document payload (`%PDF-1.7`).
const SAMPLE_PDF_BYTES: &[u8] = concat!(
    "%PDF-1.7\n",
    "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
    "2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n",
    "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n",
    "4 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n",
    "trailer << /Root 1 0 R >>\n",
    "%%EOF\n"
)
.as_bytes();

/// Minimal valid 1x1 RGBA PNG payload (`\x89PNG\r\n\x1a\n` + IHDR + IDAT + IEND).
const SAMPLE_PNG_BYTES: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // signature
    0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
    0x42, 0x60, 0x82,
];

/// Minimal valid 1x1 JPEG payload (SOI + APP0 JFIF + DQT + SOF0 + EOI).
const SAMPLE_JPEG_BYTES: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x04, 0x00, 0x10, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00,
    0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
];

/// Minimal valid lossless WebP payload (`RIFF....WEBPVP8L...`).
const SAMPLE_WEBP_BYTES: &[u8] = &[
    b'R', b'I', b'F', b'F', 0x1A, 0x00, 0x00, 0x00, b'W', b'E', b'B', b'P', b'V', b'P', b'8', b'L',
    0x0D, 0x00, 0x00, 0x00, 0x2F, 0x00, 0x00, 0x00, 0x00, 0x10, 0x07, 0x10, 0x11, 0x11, 0x88, 0x88,
    0xFE, 0x07,
];

/// Instrumenting [`StorageBackend`] spy wrapper counting every storage mutation,
/// read, list, and sync-watch invocation across the real `NextcloudSyncBackend`.
struct SpyStorageBackend {
    inner: NextcloudSyncBackend,
    mount_calls: AtomicUsize,
    unmount_calls: AtomicUsize,
    get_calls: AtomicUsize,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    list_calls: AtomicUsize,
    watch_calls: AtomicUsize,
}

impl SpyStorageBackend {
    fn wrap(inner: NextcloudSyncBackend) -> Self {
        Self {
            inner,
            mount_calls: AtomicUsize::new(0),
            unmount_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            list_calls: AtomicUsize::new(0),
            watch_calls: AtomicUsize::new(0),
        }
    }

    fn get_count(&self) -> usize {
        self.get_calls.load(Ordering::SeqCst)
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn watch_count(&self) -> usize {
        self.watch_calls.load(Ordering::SeqCst)
    }
}

impl StorageBackend for SpyStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.mount_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.unmount_calls.fetch_add(1, Ordering::SeqCst);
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
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_blob(address)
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
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.watch_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.watch_sync_state(workspace_id)
    }
}

/// Captures a deterministic recursive snapshot `(relative_path -> (len, sha256))`
/// of a directory tree to prove zero filesystem writes or temp files occurred.
fn snapshot_directory_tree(root: &Path) -> BTreeMap<String, (u64, String)> {
    fn walk(base: &Path, current: &Path, out: &mut BTreeMap<String, (u64, String)>) {
        if !current.exists() {
            return;
        }
        let mut entries: Vec<_> = fs::read_dir(current)
            .unwrap()
            .map(|res| res.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                out.insert(format!("{rel}/"), (0, "dir".to_owned()));
                walk(base, &path, out);
            } else {
                let bytes = fs::read(&path).unwrap();
                let digest = hex::encode(Sha256::digest(&bytes));
                out.insert(rel, (u64::try_from(bytes.len()).unwrap(), digest));
            }
        }
    }

    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct ViewerTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl ViewerTestHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "6b".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x6b; 32]);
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
            "viewer-it".to_owned(),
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

    fn build_desktop_with_spy(
        &self,
        desktop_cfg: &Path,
    ) -> (DesktopAppState, Arc<ViewerState>, Arc<SpyStorageBackend>) {
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path().to_path_buf(),
        ))
        .unwrap();
        let spy = Arc::new(SpyStorageBackend::wrap(nc));
        let state = DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: self.server_url.clone(),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: desktop_cfg.to_path_buf(),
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
        .with_storage_backend(Arc::clone(&spy) as Arc<dyn StorageBackend>);

        let viewer = Arc::new(ViewerState::new());
        let _hook_id = attach_viewer_purge_hook(&state, &viewer);
        (state, viewer, spy)
    }

    fn copy_keystore_to_clean_desktop_dir(
        &self,
        cli_cfg: &Path,
        device_id: &str,
        dir_name: &str,
    ) -> std::path::PathBuf {
        let desktop_cfg = self.work_dir.path().join(dir_name);
        fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
        fs::copy(
            cli_cfg
                .join("devices")
                .join(format!("{device_id}.keystore.json")),
            desktop_cfg
                .join("devices")
                .join(format!("{device_id}.keystore.json")),
        )
        .unwrap();
        desktop_cfg
    }
}

#[tokio::test]
async fn view_only_binary_ipc_delivers_exact_raw_bytes_for_pdf_png_jpeg_webp_with_zero_writes_on_close()
 {
    // Hardened CSP & capabilities remain 100% untouched.
    validate_embedded_security_configs().unwrap();

    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-cli");
    let alice_email = "alice.viewer@veil.test";
    let alice_password = "AliceViewerPassword!2026";
    let alice_passphrase = "AliceViewerKeystorePass!999";
    let alice_device = "dev_alice_viewer_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Board Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();

    // Assign `owner` briefly to initialize workspace & upload encrypted blobs, then downgrade to `viewer`
    // so desktop opens documents under a real server-enforced `ViewOnly` capability.
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let pdf_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "financials.pdf",
            "/Board/Financials.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;
    let png_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "architecture.png",
            "/Board/Architecture.png",
            Some("image/png"),
            SAMPLE_PNG_BYTES,
        )
        .await;
    let jpg_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "snapshot.jpg",
            "/Board/Snapshot.jpg",
            Some("image/jpeg"),
            SAMPLE_JPEG_BYTES,
        )
        .await;
    let webp_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "banner.webp",
            "/Board/Banner.webp",
            Some("image/webp"),
            SAMPLE_WEBP_BYTES,
        )
        .await;

    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "viewer")
        .await;

    let desktop_cfg = h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-cfg");
    let (desktop, viewer, spy) = h.build_desktop_with_spy(&desktop_cfg);

    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice_totp);
    let session = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let active_session_id = session.session_id.unwrap();

    // Capture full recursive sync_root snapshot before opening any document.
    let sync_before_all = snapshot_directory_tree(h.sync_root.path());

    let cases: [(&str, ViewOnlyFormat, &str, &str, &[u8]); 4] = [
        (
            &pdf_res,
            ViewOnlyFormat::Pdf,
            "application/pdf",
            "pdfjs_canvas",
            SAMPLE_PDF_BYTES,
        ),
        (
            &png_res,
            ViewOnlyFormat::Png,
            "image/png",
            "webgl_canvas",
            SAMPLE_PNG_BYTES,
        ),
        (
            &jpg_res,
            ViewOnlyFormat::Jpeg,
            "image/jpeg",
            "webgl_canvas",
            SAMPLE_JPEG_BYTES,
        ),
        (
            &webp_res,
            ViewOnlyFormat::Webp,
            "image/webp",
            "webgl_canvas",
            SAMPLE_WEBP_BYTES,
        ),
    ];

    for (idx, (resource_id, expected_fmt, expected_mime, expected_renderer, expected_bytes)) in
        cases.iter().enumerate()
    {
        let doc = desktop
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: workspace_id.clone(),
                resource_id: (*resource_id).to_owned(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        assert_eq!(doc.access_mode, CapabilityAccessMode::ViewOnly);
        // Each open performs 2 StorageBackend reads: the encrypted document blob and the
        // encrypted WorkspaceManifest (to reconcile live virtual_path/original_filename after
        // zero-copy rename/move).
        assert_eq!(spy.get_count(), (idx + 1) * 2);

        // Snapshot all directories before view-only descriptor, binary fetch, and close.
        let sync_before_view = snapshot_directory_tree(h.sync_root.path());
        let cfg_before_view = snapshot_directory_tree(&desktop_cfg);
        let work_before_view = snapshot_directory_tree(h.work_dir.path());

        let req = ViewOnlyDocumentRequest {
            document_session_id: doc.document_session_id,
            expected_session_id: Some(active_session_id),
        };

        let descriptor = open_view_only_descriptor_inner(&desktop, &viewer, &req).unwrap();
        assert_eq!(descriptor.format, *expected_fmt);
        assert_eq!(descriptor.mime_type, *expected_mime);
        assert_eq!(descriptor.renderer_kind, *expected_renderer);
        assert_eq!(
            descriptor.byte_length,
            u64::try_from(expected_bytes.len()).unwrap()
        );
        assert_eq!(descriptor.access_mode, CapabilityAccessMode::ViewOnly);
        assert_eq!(
            descriptor.dlp_policy,
            ViewOnlyDlpPolicyDto::for_current_build()
        );
        assert!(viewer.contains(doc.document_session_id));

        // Fetch raw binary IPC payload and verify InvokeResponseBody::Raw (NEVER Json/Base64).
        let ipc_response = fetch_view_only_payload_inner(&desktop, &viewer, &req).unwrap();
        let body = ipc_response.body().unwrap();
        match body {
            InvokeResponseBody::Raw(raw_bytes) => {
                assert_eq!(
                    raw_bytes.as_slice(),
                    *expected_bytes,
                    "raw binary IPC payload mismatch for {expected_mime}"
                );
            }
            InvokeResponseBody::Json(_) => {
                panic!("view-only payload MUST transfer as raw binary bytes, never JSON/Base64");
            }
        }
        assert_eq!(
            viewer
                .get_session(doc.document_session_id)
                .unwrap()
                .payload_fetches,
            1
        );

        // Close view-only document: immediate Rust PurgeRegistry zeroization, zero writes.
        let closed = close_view_only_document_inner(&desktop, &viewer, &req).unwrap();
        assert!(closed.closed);
        assert!(closed.viewer_session_cleared);
        assert!(closed.purged_targets >= 2);
        assert_eq!(closed.remaining_open_sessions, 0);
        assert_eq!(closed.remaining_viewer_sessions, 0);
        assert!(closed.zero_filesystem_writes);
        assert!(closed.zero_storage_sync_events);
        assert!(!viewer.contains(doc.document_session_id));

        // Verify ZERO filesystem writes in sync_root, desktop_cfg, and work_dir during
        // view-only descriptor, binary IPC fetch, and close.
        assert_eq!(
            sync_before_view,
            snapshot_directory_tree(h.sync_root.path())
        );
        assert_eq!(cfg_before_view, snapshot_directory_tree(&desktop_cfg));
        assert_eq!(work_before_view, snapshot_directory_tree(h.work_dir.path()));

        // Subsequent binary fetch MUST fail closed with DocumentSessionNotFound.
        let post_close_err = fetch_view_only_payload_inner(&desktop, &viewer, &req)
            .err()
            .unwrap();
        assert!(matches!(
            post_close_err,
            DesktopError::DocumentSessionNotFound(_)
        ));
    }

    // Verify ZERO StorageBackend writes, deletes, or sync watch mutations across the full run
    // (2 reads per open: encrypted document blob + encrypted WorkspaceManifest).
    assert_eq!(spy.get_count(), cases.len() * 2);
    assert_eq!(spy.put_count(), 0, "view-only flow must perform zero puts");
    assert_eq!(
        spy.delete_count(),
        0,
        "view-only flow must perform zero deletes"
    );
    assert_eq!(
        spy.watch_count(),
        0,
        "view-only close must not trigger storage sync watches"
    );

    // Verify ZERO writes to sync_root across the entire open + view + close lifecycle
    // and ZERO plaintext session tokens persisted to disk.
    assert_eq!(sync_before_all, snapshot_directory_tree(h.sync_root.path()));
    assert!(!desktop_cfg.join("session.json").exists());
}

#[tokio::test]
async fn view_only_rejects_unsupported_formats_and_spoofed_magic_bytes() {
    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-spoof-cli");
    let alice_email = "alice.spoof@veil.test";
    let alice_password = "AliceSpoofPassword!2026";
    let alice_passphrase = "AliceSpoofPassphrase!999";
    let alice_device = "dev_alice_spoof_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Spoof Test Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let invalid_cases: [(&str, &str, &str, &[u8]); 7] = [
        (
            "spec.docx",
            "/Docs/Spec.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            b"PK\x03\x04fake-ooxml-bytes",
        ),
        (
            "notes.txt",
            "/Docs/Notes.txt",
            "text/plain",
            b"plain text file",
        ),
        (
            "evil.html",
            "/Docs/Evil.html",
            "text/html",
            b"<html><script>alert(1)</script></html>",
        ),
        (
            "vector.svg",
            "/Docs/Vector.svg",
            "image/svg+xml",
            b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
        ),
        (
            "spoofed.pdf",
            "/Docs/Spoofed.pdf",
            "application/pdf",
            b"<html><body>Definitely not a PDF</body></html>",
        ),
        (
            "spoofed.png",
            "/Docs/Spoofed.png",
            "image/png",
            b"NOT_A_REAL_PNG_HEADER_1234567890",
        ),
        (".pdf", "/Docs/.pdf", "application/pdf", SAMPLE_PDF_BYTES),
    ];

    let mut uploaded = Vec::new();
    for (local, vpath, mime, payload) in invalid_cases {
        let res_id = h
            .encrypt_fixture(
                &alice_cfg,
                &alice_totp,
                alice_passphrase,
                &workspace_id,
                local,
                vpath,
                Some(mime),
                payload,
            )
            .await;
        uploaded.push((local, res_id));
    }

    let desktop_cfg =
        h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-spoof-cfg");
    let (desktop, viewer, _spy) = h.build_desktop_with_spy(&desktop_cfg);

    h.advance_totp_window();
    let code = h.generate_totp_code(&alice_totp);
    let sess = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();
    let auth_session_id = sess.session_id.unwrap();

    for (label, resource_id) in uploaded {
        let doc = desktop
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: workspace_id.clone(),
                resource_id,
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();

        let req = ViewOnlyDocumentRequest {
            document_session_id: doc.document_session_id,
            expected_session_id: Some(auth_session_id),
        };

        let desc_err = open_view_only_descriptor_inner(&desktop, &viewer, &req).unwrap_err();
        assert!(
            matches!(desc_err, DesktopError::InvalidInput(_)),
            "expected InvalidInput descriptor rejection for `{label}`, got {desc_err:?}"
        );

        let payload_err = fetch_view_only_payload_inner(&desktop, &viewer, &req)
            .err()
            .unwrap();
        assert!(
            matches!(payload_err, DesktopError::InvalidInput(_)),
            "expected InvalidInput binary payload rejection for `{label}`, got {payload_err:?}"
        );

        assert_eq!(viewer.active_session_count(), 0);
        desktop
            .close_document_session(doc.document_session_id)
            .unwrap();
    }
}

#[tokio::test]
async fn view_only_enforces_session_continuity_expiry_and_purge_registry_hooks() {
    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-lifecycle-cli");
    let alice_email = "alice.lifecycle@veil.test";
    let alice_password = "AliceLifecyclePassword!2026";
    let alice_passphrase = "AliceLifecyclePassphrase!999";
    let alice_device = "dev_alice_lifecycle_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Lifecycle Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let pdf_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "lifecycle.pdf",
            "/Board/Lifecycle.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;

    let desktop_cfg =
        h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-lifecycle-cfg");
    let (desktop, viewer, _spy) = h.build_desktop_with_spy(&desktop_cfg);

    // 1. Unauthenticated must fail closed.
    let dummy_req = ViewOnlyDocumentRequest {
        document_session_id: Uuid::new_v4(),
        expected_session_id: None,
    };
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &dummy_req),
        Err(DesktopError::NotAuthenticated(_))
    ));

    // 2. PendingTotp must fail closed with TotpRequired.
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        open_view_only_descriptor_inner(&desktop, &viewer, &dummy_req),
        Err(DesktopError::TotpRequired(_))
    ));

    // Promote to Authenticated via verify_totp.
    h.advance_totp_window();
    let totp = h.generate_totp_code(&alice_totp);
    let auth = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp),
        })
        .await
        .unwrap();
    let auth_session_id = auth.session_id.unwrap();

    // Open document and verify mismatched expected_session_id fails closed.
    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let wrong_session_req = ViewOnlyDocumentRequest {
        document_session_id: doc.document_session_id,
        expected_session_id: Some(Uuid::new_v4()),
    };
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &wrong_session_req),
        Err(DesktopError::SessionLocked(_))
    ));

    // Valid open -> registered in ViewerState.
    let valid_req = ViewOnlyDocumentRequest {
        document_session_id: doc.document_session_id,
        expected_session_id: Some(auth_session_id),
    };
    let _ = open_view_only_descriptor_inner(&desktop, &viewer, &valid_req).unwrap();
    assert_eq!(viewer.active_session_count(), 1);

    // 3. `lock_session` automatically triggers PurgeRegistry hook and clears ViewerState.
    let _ = desktop.lock_session();
    assert_eq!(viewer.active_session_count(), 0);
    assert!(viewer.total_purge_events() >= 1);
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &valid_req),
        Err(DesktopError::SessionLocked(_))
    ));

    // 4. Re-login, open, and verify `logout` clears ViewerState via PurgeRegistry hook.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let req2 = ViewOnlyDocumentRequest {
        document_session_id: doc2.document_session_id,
        expected_session_id: None,
    };
    let _ = open_view_only_descriptor_inner(&desktop, &viewer, &req2).unwrap();
    assert_eq!(viewer.active_session_count(), 1);

    let _ = desktop.logout().await.unwrap();
    assert_eq!(viewer.active_session_count(), 0);
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &req2),
        Err(DesktopError::NotAuthenticated(_))
    ));

    // 5. Re-login, open, and verify `purge_all_for_window_close` clears ViewerState.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let doc3 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let req3 = ViewOnlyDocumentRequest {
        document_session_id: doc3.document_session_id,
        expected_session_id: None,
    };
    let _ = open_view_only_descriptor_inner(&desktop, &viewer, &req3).unwrap();
    assert_eq!(viewer.active_session_count(), 1);
    let _ = desktop.purge_all_for_window_close();
    assert_eq!(viewer.active_session_count(), 0);

    // 6. Re-login, open, and verify `purge_all_for_app_exit` clears ViewerState.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let doc4 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let req4 = ViewOnlyDocumentRequest {
        document_session_id: doc4.document_session_id,
        expected_session_id: None,
    };
    let _ = open_view_only_descriptor_inner(&desktop, &viewer, &req4).unwrap();
    assert_eq!(viewer.active_session_count(), 1);
    let _ = desktop.purge_all_for_app_exit();
    assert_eq!(viewer.active_session_count(), 0);

    // 7. Re-login, open, advance clock past capability claim expiry (120s), and verify fail-closed.
    h.advance_totp_window();
    let _ = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let doc5 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id,
            resource_id: pdf_res,
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    h.clock.advance_secs(125);
    let req5 = ViewOnlyDocumentRequest {
        document_session_id: doc5.document_session_id,
        expected_session_id: None,
    };
    assert!(matches!(
        open_view_only_descriptor_inner(&desktop, &viewer, &req5),
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert_eq!(desktop.open_document_session_count(), 0);
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &req5),
        Err(DesktopError::DocumentSessionNotFound(_) | DesktopError::CapabilityDenied(_))
    ));
    assert_eq!(viewer.active_session_count(), 0);
}

#[tokio::test]
async fn view_only_rejects_oversized_payload_and_keeps_viewer_state_clean_under_concurrent_lock() {
    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-limit-cli");
    let alice_email = "alice.limit@veil.test";
    let alice_password = "AliceLimitPassword!2026";
    let alice_passphrase = "AliceLimitPassphrase!999";
    let alice_device = "dev_alice_limit_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Limit & Race Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;

    let pdf_res = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "oversize.pdf",
            "/Docs/Oversize.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;

    let desktop_cfg =
        h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-limit-cfg");
    let (desktop, viewer, _spy) = h.build_desktop_with_spy(&desktop_cfg);
    let desktop = Arc::new(desktop);

    h.advance_totp_window();
    let sess = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(h.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let auth_session_id = sess.session_id.unwrap();

    let doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_res.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let req = ViewOnlyDocumentRequest {
        document_session_id: doc.document_session_id,
        expected_session_id: Some(auth_session_id),
    };

    // 1. Oversized payload (exceeding max_bytes) must fail BEFORE allocation and leave ViewerState clean.
    let small_limit = SAMPLE_PDF_BYTES.len() - 1;
    let desc_err = veil_desktop::viewer::open_view_only_descriptor_with_limit_inner(
        &desktop,
        &viewer,
        &req,
        small_limit,
    )
    .unwrap_err();
    assert!(matches!(desc_err, DesktopError::InvalidInput(_)));
    assert_eq!(viewer.active_session_count(), 0);

    assert!(matches!(
        veil_desktop::viewer::fetch_view_only_payload_with_limit_inner(
            &desktop,
            &viewer,
            &req,
            small_limit,
        ),
        Err(DesktopError::InvalidInput(_))
    ));
    assert_eq!(viewer.active_session_count(), 0);

    // 2. Concurrent viewer fetches racing against `lock_session()` must NEVER leave stale entries in ViewerState.
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for worker_idx in 0..3 {
        let desktop_worker = Arc::clone(&desktop);
        let viewer_worker = Arc::clone(&viewer);
        let req_worker = req.clone();
        let barrier_worker = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier_worker.wait();
            for _ in 0..50 {
                if worker_idx % 2 == 0 {
                    let _ = open_view_only_descriptor_inner(
                        &desktop_worker,
                        &viewer_worker,
                        &req_worker,
                    );
                } else {
                    let _ =
                        fetch_view_only_payload_inner(&desktop_worker, &viewer_worker, &req_worker);
                }
            }
        }));
    }
    let lock_desktop = Arc::clone(&desktop);
    let lock_barrier = Arc::clone(&barrier);
    let lock_handle = std::thread::spawn(move || {
        lock_barrier.wait();
        lock_desktop.lock_session()
    });

    for h_thread in handles {
        h_thread.join().unwrap();
    }
    let _ = lock_handle.join().unwrap();

    // After lock_session and all concurrent threads finish, ViewerState MUST be empty!
    assert_eq!(
        viewer.active_session_count(),
        0,
        "ViewerState must never retain stale entries after concurrent lock_session"
    );
}

#[tokio::test]
async fn mandatory_watermark_enforced_in_fetch_view_only_payload_and_fail_closed_latch() {
    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-wm-cli");
    let alice_email = "alice-wm-viewer@veil.test";
    let alice_password = "AliceWmViewerPassword!2026";
    let alice_passphrase = "AliceWmViewerKeystore!2026";
    let alice_device = "dev_alice_wm_viewer_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;
    h.advance_totp_window();
    let ws_code = h.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_passphrase.to_owned()]);
    let ws_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Watermark Viewer Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;
    let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "owner")
        .await;
    let pdf_a = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "memo_a.pdf",
            "/Board/Memo_A.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;
    let pdf_b = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &workspace_id,
            "memo_b.pdf",
            "/Board/Memo_B.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;

    // Assign viewer role and install a mandatory watermark ABAC policy rule.
    h.assign_role(&mut admin, &workspace_id, &alice_user_id, "viewer")
        .await;
    h.advance_totp_window();
    let step_code = h.generate_totp_code(&admin.totp_secret);
    let step_resp: Value = h
        .http
        .post(h.url("/v1/auth/totp/verify"))
        .bearer_auth(&admin.access_token)
        .json(&json!({ "code": step_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let step_up = step_resp["step_up_token"].as_str().unwrap();
    let rule_resp = h
        .http
        .post(h.url(&format!("/v1/policies/{workspace_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, step_up)
        .json(&json!({
            "effect": "allow",
            "priority": 100,
            "condition": { "type": "always" },
            "capabilities": {
                "access_mode": "view_only",
                "watermark_required": true,
                "watermark_label": "BOARD-STRICT",
                "max_session_ttl_secs": 120
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    let desktop_cfg =
        h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-wm-cfg");
    let (desktop, viewer, _spy) = h.build_desktop_with_spy(&desktop_cfg);

    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice_totp);
    let session = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let active_session_id = session.session_id.unwrap();

    let doc_a = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_a,
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc_a.watermark_required);

    let doc_b = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: workspace_id.clone(),
            resource_id: pdf_b,
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc_b.watermark_required);

    let req_a = ViewOnlyDocumentRequest {
        document_session_id: doc_a.document_session_id,
        expected_session_id: Some(active_session_id),
    };
    let req_b = ViewOnlyDocumentRequest {
        document_session_id: doc_b.document_session_id,
        expected_session_id: Some(active_session_id),
    };

    // 1. BEFORE build_document_watermark_spec is called, fetch_view_only_payload MUST fail closed!
    assert!(
        matches!(
            fetch_view_only_payload_inner(&desktop, &viewer, &req_a),
            Err(DesktopError::SecurityPolicyViolation(_))
        ),
        "expected SecurityPolicyViolation before watermark verification"
    );
    assert_eq!(viewer.active_session_count(), 0);

    // 2. Verify watermark for doc_a (fresh /v1/auth/me) -> payload fetch succeeds!
    let spec_a = desktop
        .watermark_state()
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_a.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(spec_a.server_verified);
    let payload_a = fetch_view_only_payload_inner(&desktop, &viewer, &req_a).unwrap();
    match payload_a.body().unwrap() {
        InvokeResponseBody::Raw(bytes) => assert_eq!(bytes.as_slice(), SAMPLE_PDF_BYTES),
        InvokeResponseBody::Json(_) => panic!("expected Raw binary IPC response"),
    }

    // 3. Verify watermark for doc_b (hits session cache!) -> cache-hit path MUST record per-doc attestation!
    let spec_b = desktop
        .watermark_state()
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(spec_b.server_verified);
    let payload_b = fetch_view_only_payload_inner(&desktop, &viewer, &req_b).unwrap();
    match payload_b.body().unwrap() {
        InvokeResponseBody::Raw(bytes) => assert_eq!(bytes.as_slice(), SAMPLE_PDF_BYTES),
        InvokeResponseBody::Json(_) => panic!("expected Raw binary IPC response"),
    }

    // 4. Latched fail-closed report on doc_a blocks BOTH fetch_view_only_payload AND build_document_watermark_spec,
    //    while leaving doc_b unaffected.
    report_watermark_fail_closed_inner(
        &desktop,
        &desktop.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_a.document_session_id,
            reason: "dom_overlay_tampered".to_owned(),
        },
    )
    .unwrap();
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &req_a),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        desktop
            .watermark_state()
            .build_document_watermark_spec(
                &desktop,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_a.document_session_id,
                    force_refresh: true,
                },
            )
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(fetch_view_only_payload_inner(&desktop, &viewer, &req_b).is_ok());

    // 5. Short TTL expiry on WatermarkState MUST reject stale watermark verification.
    let short_ttl_wm = Arc::new(WatermarkState::with_cache_ttl(Duration::from_millis(25)));
    desktop.attach_watermark_state(Arc::clone(&short_ttl_wm));
    let _ = short_ttl_wm
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &req_b),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 6. Re-verify then purge() -> fetch_view_only_payload fails closed immediately.
    let fresh_wm = Arc::new(WatermarkState::new());
    desktop.attach_watermark_state(Arc::clone(&fresh_wm));
    let _ = fresh_wm
        .build_document_watermark_spec(
            &desktop,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(fetch_view_only_payload_inner(&desktop, &viewer, &req_b).is_ok());
    fresh_wm.purge();
    assert!(matches!(
        fetch_view_only_payload_inner(&desktop, &viewer, &req_b),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
}

#[tokio::test]
async fn viewer_state_clears_per_document_on_direct_close_and_workspace_switch() {
    let h = ViewerTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-cleanup-cli");
    let alice_email = "alice-cleanup-viewer@veil.test";
    let alice_password = "AliceCleanupPassword!2026";
    let alice_passphrase = "AliceCleanupKeystore!2026";
    let alice_device = "dev_alice_cleanup_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;
    h.advance_totp_window();
    let ws1_code = h.generate_totp_code(&alice_totp);
    let mut ws1_in = ScriptedSecretInput::from_stdin_lines([ws1_code, alice_passphrase.to_owned()]);
    let ws1_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Cleanup Vault One",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws1_in,
        )
        .await;
    let ws1 = ws1_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &ws1, &alice_user_id, "owner")
        .await;

    h.advance_totp_window();
    let ws2_code = h.generate_totp_code(&alice_totp);
    let mut ws2_in = ScriptedSecretInput::from_stdin_lines([ws2_code, alice_passphrase.to_owned()]);
    let ws2_out = h
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Cleanup Vault Two",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws2_in,
        )
        .await;
    let ws2 = ws2_out["workspace_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &ws2, &alice_user_id, "owner")
        .await;

    let pdf1 = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &ws1,
            "one.pdf",
            "/One.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;
    let pdf2 = h
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_passphrase,
            &ws2,
            "two.pdf",
            "/Two.pdf",
            Some("application/pdf"),
            SAMPLE_PDF_BYTES,
        )
        .await;

    h.assign_role(&mut admin, &ws1, &alice_user_id, "viewer")
        .await;
    h.assign_role(&mut admin, &ws2, &alice_user_id, "viewer")
        .await;

    let desktop_cfg =
        h.copy_keystore_to_clean_desktop_dir(&alice_cfg, alice_device, "desktop-cleanup-cfg");
    let (desktop, viewer, _spy) = h.build_desktop_with_spy(&desktop_cfg);

    h.advance_totp_window();
    let login_totp = h.generate_totp_code(&alice_totp);
    let session = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let active_session_id = session.session_id.unwrap();

    let doc1 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws1.clone(),
            resource_id: pdf1.clone(),
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let doc2 = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws2.clone(),
            resource_id: pdf2,
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();

    let _ = open_view_only_descriptor_inner(
        &desktop,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: doc1.document_session_id,
            expected_session_id: Some(active_session_id),
        },
    )
    .unwrap();
    let _ = open_view_only_descriptor_inner(
        &desktop,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: doc2.document_session_id,
            expected_session_id: Some(active_session_id),
        },
    )
    .unwrap();
    assert_eq!(viewer.active_session_count(), 2);

    // 1. Direct `DesktopAppState::close_document_session(doc1)` MUST remove doc1 from ViewerState
    //    while leaving doc2 tracked.
    let _ = desktop
        .close_document_session(doc1.document_session_id)
        .unwrap();
    assert!(!viewer.contains(doc1.document_session_id));
    assert!(viewer.contains(doc2.document_session_id));
    assert_eq!(viewer.active_session_count(), 1);

    // 2. Re-open doc1 in ws1, then `purge_documents_not_in_workspace(&ws2)` MUST clear doc1 from ViewerState
    //    while preserving doc2 in ws2.
    let doc1_reopened = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws1,
            resource_id: pdf1,
            device_id: Some(alice_device.to_owned()),
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let _ = open_view_only_descriptor_inner(
        &desktop,
        &viewer,
        &ViewOnlyDocumentRequest {
            document_session_id: doc1_reopened.document_session_id,
            expected_session_id: Some(active_session_id),
        },
    )
    .unwrap();
    assert_eq!(viewer.active_session_count(), 2);

    let foreign_purge = desktop.purge_documents_not_in_workspace(&ws2);
    assert_eq!(foreign_purge.purged_document_sessions, 1);
    assert!(!viewer.contains(doc1_reopened.document_session_id));
    assert!(viewer.contains(doc2.document_session_id));
    assert_eq!(viewer.active_session_count(), 1);

    // 3. `purge_documents_for_workspace_switch()` MUST clear all remaining ViewerState records.
    let switch_purge = desktop.purge_documents_for_workspace_switch();
    assert_eq!(switch_purge.purged_document_sessions, 1);
    assert_eq!(viewer.active_session_count(), 0);
}
