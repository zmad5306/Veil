//! End-to-end integration tests for Veil Desktop's sandboxed `LibreOfficeKit`
//! host bridge (`crates/veil-desktop/src/lok_bridge.rs`, Story `#97`).
//!
//! Covers:
//! 1. Runtime & worker binary discovery + `StrictFailClosed` sandbox enforcement.
//! 2. Full Writer (`.docx`), Calc (`.xlsx`), and Impress (`.pptx`) workflows over
//!    real OS `MemoryPipeChannel` (`InProcessMockPipe` + real `veil-lok-worker --mock`
//!    binary spawned strictly via `veil-sandbox::SandboxExecutor`):
//!    - Binary tile & part-preview encoding (`[w_u32_le][h_u32_le][RGBA8]`) + max bounds.
//!    - Key/mouse/UNO forwarding, `veil://lok-state-changed`, `veil://lok-cell-formula`,
//!      `veil://lok-cell-address`, `veil://lok-parts-changed` via `ChannelLokEventSink`.
//!    - Dual host+worker fail-closed dangerous UNO rejection (`.uno:SaveAs`, `.uno:Print`,
//!      `.uno:RunMacro`, `.uno:OpenHyperlinkOnCursor`).
//!    - Non-Office format (`.txt`, `.md`, `.pdf`) and `ViewOnly` capability rejection.
//! 3. Security & lifecycle teardown enforcement:
//!    - Access-token expiration, capability-claim expiration, display-capture loss,
//!      mandatory `#44` watermark tamper (`WatermarkState::register_fail_closed_hook`),
//!      `lock_session`, `logout`, and `lok_close_document` deterministically kill & reap
//!      the worker and emit ZERO post-close/post-tamper events.
//! 4. `lok_save_document` audited save pipeline:
//!    - Fresh CSPRNG nonces, crash-safe DEK key rotation (`rotate_key: true`),
//!      HTTP `404`-only stale collaborator pruning, and HTTP `403` fail-closed save abort.
//! 5. Real `LibreOfficeKit` end-to-end test (`VEIL_LOK_REQUIRE_REAL=1`) rendering real
//!    Deflate `.docx`, `.xlsx`, and `.pptx` documents through `veil-desktop` +
//!    `veil-lok-worker` + `veil-sandbox`, editing, saving back to blind storage with zero
//!    host plaintext files, and reaping cleanly.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State as AxumState};
use axum::http::StatusCode as AxumStatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use chrono::Utc;
use clap::Parser as _;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore, run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    ChannelLokEventSink, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    EVENT_LOK_CELL_ADDRESS, EVENT_LOK_CELL_FORMULA, EVENT_LOK_CURSOR, EVENT_LOK_PARTS_CHANGED,
    EVENT_LOK_STATE_CHANGED, EditorIoCloseRequest, EditorIoService, EditorSaveDocumentRequest,
    LOK_TILE_BINARY_HEADER_BYTES, LoginRequest, LokBridgeConfig, LokBridgeManager,
    LokDocumentSessionRefRequest, LokOpenDocumentRequest, LokPostKeyRequest, LokPostMouseRequest,
    LokPostUnoCommandRequest, LokRenderPartPreviewRequest, LokRenderTileRequest,
    LokSetCellFormulaRequest, LokSetClientZoomRequest, LokSetPartRequest, LokWorkerLaunchMode,
    NoopLokEventSink, ReportWatermarkFailClosedRequest, SandboxPostureManager,
    SandboxSecurityConfig, UnlockVaultRequest, VerifyTotpRequest, discover_worker_binary,
    encode_tile_binary_payload, report_watermark_fail_closed_inner,
};
use veil_lok_worker::{
    LokDocumentFormat, LokDocumentType, LokKeyEventType, LokMouseEventType,
    MAX_PREVIEW_DIMENSION_PX, MAX_TILE_DIMENSION_PX, VEIL_LOK_PROGRAM_PATH_ENV,
    validate_libreoffice_program_dir,
};
use veil_sandbox::{
    HardwareAttestationReport, HardwareIsolationPosture, OsPipeSandboxExecutor,
    SandboxConfinementTier, SandboxEnforcementMode, SandboxExecutor, SandboxHostPosture,
    SandboxPlatform,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobId, NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend,
    WorkspaceId as StorageWorkspaceId,
};

const BOOTSTRAP_SECRET: &str = "veil-lok-bridge-it-bootstrap-secret-2026";

/// Process-wide async lock serializing every test in this binary that spawns an external
/// `veil-lok-worker` (or fake worker) process or snapshots/polls global ephemeral scratch
/// directories (`/dev/shm`, `/private/tmp`, `std::env::temp_dir()`) for `vh-*` / `vlok-*`
/// entries. Held from before initial snapshots through full worker teardown, leak
/// assertions, and `LokBridgeManager` drop so concurrent tests never cross-contaminate
/// global host scratch directory snapshots.
static EPHEMERAL_SCRATCH_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(target_os = "macos")]
fn primary_ephemeral_scratch_dir() -> &'static Path {
    Path::new("/private/tmp")
}

#[cfg(not(target_os = "macos"))]
fn primary_ephemeral_scratch_dir() -> &'static Path {
    Path::new("/dev/shm")
}
const REQUIRE_REAL_ENV: &str = "VEIL_LOK_REQUIRE_REAL";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct LokIntegrationHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    passphrases: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl LokIntegrationHarness {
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
            passphrases: std::sync::Mutex::new(std::collections::HashMap::new()),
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
            "lok-bridge-it".to_owned(),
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
        let email = "admin-lok@veil.test";
        let password = "AdminLokPassword!99";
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
        self.passphrases
            .lock()
            .unwrap()
            .insert(config_dir.to_path_buf(), passphrase.to_owned());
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

    async fn create_workspace(
        &self,
        admin: &mut AdminActor,
        owner_user_id: &str,
        config_dir: &Path,
        totp_secret: &str,
        name: &str,
    ) -> String {
        let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
        self.assign_role(admin, &ws_id, owner_user_id, "owner")
            .await;

        let passphrase = self
            .passphrases
            .lock()
            .unwrap()
            .get(config_dir)
            .cloned()
            .expect("provisioned passphrase for config_dir");
        self.advance_totp_window();
        let totp_code = self.generate_totp_code(totp_secret);
        let mut ws_in = ScriptedSecretInput::from_stdin_lines([totp_code, passphrase]);
        let _ = self
            .run_cli(
                config_dir,
                &[
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--workspace-id",
                    &ws_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut ws_in,
            )
            .await;
        ws_id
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
    ) -> (String, String) {
        let staging_dir = tempfile::tempdir().unwrap();
        let local_file = staging_dir.path().join(filename);
        fs::write(&local_file, payload).unwrap();

        self.advance_totp_window();
        let totp_code = self.generate_totp_code(totp_secret);
        let mut up_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), totp_code]);
        let normalized_vpath = if virtual_path.starts_with('/') {
            virtual_path.to_owned()
        } else {
            format!("/{virtual_path}")
        };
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
                    &normalized_vpath,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut up_in,
            )
            .await;
        (
            up["resource_id"].as_str().unwrap().to_owned(),
            up["opaque_blob_id"].as_str().unwrap().to_owned(),
        )
    }

    async fn upload_restricted_document(
        &self,
        config_dir: &Path,
        workspace_id: &str,
        passphrase: &str,
        totp_secret: &str,
        filename: &str,
        virtual_path: &str,
        payload: &[u8],
    ) -> (String, String) {
        let staging_dir = tempfile::tempdir().unwrap();
        let local_file = staging_dir.path().join(filename);
        fs::write(&local_file, payload).unwrap();

        self.advance_totp_window();
        let totp_code = self.generate_totp_code(totp_secret);
        let mut up_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), totp_code]);
        let normalized_vpath = if virtual_path.starts_with('/') {
            virtual_path.to_owned()
        } else {
            format!("/{virtual_path}")
        };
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
                    &normalized_vpath,
                    "--restricted",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut up_in,
            )
            .await;
        (
            up["resource_id"].as_str().unwrap().to_owned(),
            up["opaque_blob_id"].as_str().unwrap().to_owned(),
        )
    }

    fn desktop_state(&self, config_dir: &Path) -> Arc<DesktopAppState> {
        self.desktop_state_with_server_url(config_dir, &self.server_url)
    }

    fn desktop_state_with_server_url(
        &self,
        config_dir: &Path,
        server_url: &str,
    ) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: server_url.to_owned(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                        sync_root: None,
                    },
                    sandbox_enforcement: SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap(),
        )
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        email: &str,
        password: &str,
        totp_secret: &str,
    ) -> Uuid {
        let _ = state
            .login(LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password),
                totp_code: None,
            })
            .await
            .unwrap();
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let sess = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        sess.session_id.unwrap()
    }

    fn nextcloud_backend(&self) -> NextcloudSyncBackend {
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap()
    }
}

// ---------------------------------------------------------------------------
// Valid Deflate (ZIP Method 8) OOXML Fixtures
// ---------------------------------------------------------------------------

fn build_deflate_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central_dir = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let mut crc_hasher = crc32fast::Hasher::new();
        crc_hasher.update(data);
        let crc = crc_hasher.finalize();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        let compressed = encoder.finish().unwrap();

        let local_offset = u32::try_from(archive.len()).unwrap();
        let comp_len = u32::try_from(compressed.len()).unwrap();
        let uncomp_len = u32::try_from(data.len()).unwrap();
        let name_len = u16::try_from(name_bytes.len()).unwrap();

        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&8u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&comp_len.to_le_bytes());
        archive.extend_from_slice(&uncomp_len.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(&compressed);

        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&8u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(archive.len()).unwrap();
    let cd_size = u32::try_from(central_dir.len()).unwrap();
    let entry_count = u16::try_from(entries.len()).unwrap();
    archive.extend_from_slice(&central_dir);
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn read_zip_entry(zip_bytes: &[u8], target_name: &str) -> Result<Vec<u8>, String> {
    let mut eocd_pos = None;
    let search_start = zip_bytes.len().saturating_sub(65_557);
    for pos in (search_start..=zip_bytes.len().saturating_sub(22)).rev() {
        if zip_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_pos = Some(pos);
            break;
        }
    }
    let eocd = eocd_pos.ok_or_else(|| "missing ZIP EOCD".to_owned())?;
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd + 12],
        zip_bytes[eocd + 13],
        zip_bytes[eocd + 14],
        zip_bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd + 16],
        zip_bytes[eocd + 17],
        zip_bytes[eocd + 18],
        zip_bytes[eocd + 19],
    ]) as usize;

    let mut cur = cd_offset;
    let cd_end = cd_offset.saturating_add(cd_size).min(zip_bytes.len());
    while cur + 46 <= cd_end {
        if zip_bytes[cur..cur + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = u16::from_le_bytes([zip_bytes[cur + 10], zip_bytes[cur + 11]]);
        let comp_size = u32::from_le_bytes([
            zip_bytes[cur + 20],
            zip_bytes[cur + 21],
            zip_bytes[cur + 22],
            zip_bytes[cur + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([zip_bytes[cur + 28], zip_bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[cur + 30], zip_bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip_bytes[cur + 32], zip_bytes[cur + 33]]) as usize;
        let local_off = u32::from_le_bytes([
            zip_bytes[cur + 42],
            zip_bytes[cur + 43],
            zip_bytes[cur + 44],
            zip_bytes[cur + 45],
        ]) as usize;
        let name = std::str::from_utf8(&zip_bytes[cur + 46..cur + 46 + name_len])
            .map_err(|e| e.to_string())?;
        if name == target_name {
            let l_name_len =
                u16::from_le_bytes([zip_bytes[local_off + 26], zip_bytes[local_off + 27]]) as usize;
            let l_extra_len =
                u16::from_le_bytes([zip_bytes[local_off + 28], zip_bytes[local_off + 29]]) as usize;
            let data_start = local_off + 30 + l_name_len + l_extra_len;
            let comp_slice = &zip_bytes[data_start..data_start + comp_size];
            return match method {
                0 => Ok(comp_slice.to_vec()),
                8 => {
                    let mut dec = DeflateDecoder::new(comp_slice);
                    let mut out = Vec::new();
                    dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
                    Ok(out)
                }
                other => Err(format!("unsupported method {other}")),
            };
        }
        cur += 46 + name_len + extra_len + comment_len;
    }
    Err(format!("entry `{target_name}` not found"))
}

fn build_real_docx_fixture(body_text: &str) -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:rPr><w:sz w:val="48"/><w:color w:val="1A237E"/></w:rPr>
        <w:t>{body_text}</w:t>
      </w:r>
    </w:p>
    <w:sectPr>
      <w:pgSz w:w="12240" w:h="15840"/>
      <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/>
    </w:sectPr>
  </w:body>
</w:document>"#
    );
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("word/document.xml", doc_xml.as_bytes()),
    ])
}

fn build_real_xlsx_fixture(canary: &str) -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Sheet1" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1"><v>10</v></c>
      <c r="B1" t="inlineStr"><is><t>{canary}</t></is></c>
    </row>
    <row r="2">
      <c r="A2"><v>20</v></c>
    </row>
  </sheetData>
</worksheet>"#
    );
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ])
}

fn build_real_pptx_fixture(canary: &str) -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  <Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let presentation = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
  </p:sldIdLst>
  <p:sldSz cx="9144000" cy="6858000" type="screen4x3"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>
</Relationships>"#;
    let slide1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg><p:bgPr><a:solidFill><a:srgbClr val="1565C0"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr/>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Title 1"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="914400" y="914400"/><a:ext cx="7315200" cy="1828800"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill>
        </p:spPr>
        <p:txBody>
          <a:bodyPr/><a:lstStyle/>
          <a:p><a:r><a:rPr sz="4400" b="1"><a:solidFill><a:srgbClr val="000000"/></a:solidFill></a:rPr><a:t>Slide One {canary}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#
    );
    let slide2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg><p:bgPr><a:solidFill><a:srgbClr val="C62828"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr/>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Title 2"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="914400" y="2743200"/><a:ext cx="7315200" cy="1828800"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="FFF176"/></a:solidFill>
        </p:spPr>
        <p:txBody>
          <a:bodyPr/><a:lstStyle/>
          <a:p><a:r><a:rPr sz="4400" b="1"><a:solidFill><a:srgbClr val="1B5E20"/></a:solidFill></a:rPr><a:t>Slide Two Distinct</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#;
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("ppt/presentation.xml", presentation),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ("ppt/slides/slide2.xml", slide2),
    ])
}

fn drain_events(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<(&'static str, Value)>,
) -> Vec<(&'static str, Value)> {
    let mut out = Vec::new();
    while let Ok(item) = rx.try_recv() {
        out.push(item);
    }
    out
}

fn assert_non_uniform_rgba(rgba: &[u8], label: &str) {
    assert!(!rgba.is_empty(), "{label}: empty RGBA buffer");
    assert_eq!(rgba.len() % 4, 0, "{label}: RGBA len not multiple of 4");
    let unique: HashSet<[u8; 4]> = rgba
        .chunks_exact(4)
        .map(|c| [c[0], c[1], c[2], c[3]])
        .collect();
    assert!(
        unique.len() > 2,
        "{label}: expected non-uniform tile (>2 distinct colors), got {}",
        unique.len()
    );
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, u64> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, u64>) {
        if let Ok(entries) = fs::read_dir(cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = entry.metadata() {
                    if meta.is_dir() {
                        walk(base, &p, out);
                    } else if let Ok(rel) = p.strip_prefix(base) {
                        out.insert(rel.to_path_buf(), meta.len());
                    }
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Test 1: Discovery & StrictFailClosed Sandbox Posture
// ---------------------------------------------------------------------------

#[test]
fn lok_discovery_and_strict_sandbox_posture_fail_closed() {
    let fallback = OsPipeSandboxExecutor::new();
    let unavailable_posture = SandboxHostPosture {
        platform: SandboxPlatform::Linux,
        os_sandbox_available: false,
        active_tier: SandboxConfinementTier::OsPipeOnly,
        active_executor_name: fallback.name().to_owned(),
        capabilities: fallback.capabilities(),
        hardware_attestation: HardwareAttestationReport {
            posture: HardwareIsolationPosture::SoftwareOnly,
            verified: false,
            platform: "linux".to_owned(),
            key_algorithm: "x25519".to_owned(),
            details: "disabled for test".to_owned(),
        },
        details: "native sandbox disabled".to_owned(),
    };

    let strict_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::StrictFailClosed,
        },
        unavailable_posture,
        None,
    ));

    let mgr = LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        strict_posture,
    );
    let status = mgr.runtime_status();
    assert!(
        !status.available,
        "strict non-compliant posture must report unavailable"
    );
    assert!(!status.sandbox_compliant);
    assert_eq!(status.supported_formats, vec!["docx", "xlsx", "pptx"]);
    assert!(status.fallback_available);

    // Invalid explicit program_dir_override fails closed (never falls back silently).
    let adaptive_posture = Arc::new(SandboxPostureManager::new(SandboxSecurityConfig {
        enforcement: SandboxEnforcementMode::PlatformAdaptive,
    }));
    let bad_prog_mgr = LokBridgeManager::with_config(
        LokBridgeConfig {
            program_dir_override: Some(PathBuf::from("/nonexistent/veil-libreoffice/program")),
            launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        adaptive_posture,
    );
    let bad_status = bad_prog_mgr.runtime_status();
    assert!(!bad_status.available);
    assert_eq!(bad_status.discovery_source, "unavailable");
    assert!(bad_status.display_path.is_none());
}

// ---------------------------------------------------------------------------
// Test 2: Full Writer / Calc / Impress Workflows, Events & UNO Guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lok_mock_pipe_end_to_end_writer_calc_impress_events_and_uno_blocking() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-lok@veil.test",
            "AliceLokPass!99",
            "dev-alice-1",
            "alice-keystore-pass-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "OfficeWS")
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "alice-keystore-pass-99",
            &alice_totp,
            "report.docx",
            "docs/report.docx",
            &build_real_docx_fixture("Initial Veil Draft"),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "alice-keystore-pass-99",
            &alice_totp,
            "budget.xlsx",
            "sheets/budget.xlsx",
            &build_real_xlsx_fixture("Q4"),
        )
        .await;
    let (pptx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "alice-keystore-pass-99",
            &alice_totp,
            "deck.pptx",
            "slides/deck.pptx",
            &build_real_pptx_fixture("Pitch"),
        )
        .await;
    let (txt_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "alice-keystore-pass-99",
            &alice_totp,
            "notes.txt",
            "notes.txt",
            b"plain text file",
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-lok@veil.test",
            "AliceLokPass!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, mut event_rx) = ChannelLokEventSink::pair();

    // Non-Office `.txt` must be rejected fail-closed by LOK bridge.
    let txt_err = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(txt_res),
                device_id: None,
                passphrase: Some(SecretText::new("alice-keystore-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(txt_err, DesktopError::InvalidInput(_)));
    assert_eq!(state.open_document_session_count(), 0);

    // --- 1. Writer (.docx) ---
    let docx_open = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("alice-keystore-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_doc_id = docx_open.document.document_session_id;
    assert_eq!(docx_open.format, LokDocumentFormat::Docx);
    assert_eq!(docx_open.metadata.doc_type, LokDocumentType::Text);
    assert!(docx_open.watermark_spec.server_verified);
    assert_eq!(editor_io.active_channel_count(), 1);

    // Render tile + verify binary header encoding & max dimension enforcement
    let tile = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 256,
                canvas_height_px: 256,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 3840,
                tile_height_twips: 3840,
            },
        )
        .await
        .unwrap();
    let encoded = encode_tile_binary_payload(&tile, MAX_TILE_DIMENSION_PX).unwrap();
    assert_eq!(encoded.len(), LOK_TILE_BINARY_HEADER_BYTES + 256 * 256 * 4);
    assert_non_uniform_rgba(&encoded[LOK_TILE_BINARY_HEADER_BYTES..], "mock docx tile");

    let oversize_err = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: MAX_TILE_DIMENSION_PX + 1,
                canvas_height_px: 64,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1440,
                tile_height_twips: 1440,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(oversize_err, DesktopError::InvalidInput(_)));

    // Key, mouse, zoom, and allowlisted UNO (.uno:Bold -> veil://lok-state-changed)
    let _ = drain_events(&mut event_rx);
    lok_bridge
        .post_key(
            &state,
            &sink,
            LokPostKeyRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'Z'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    lok_bridge
        .post_mouse(
            &state,
            &sink,
            LokPostMouseRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                event_type: LokMouseEventType::MouseButtonDown,
                x_twips: 720,
                y_twips: 720,
                count: 1,
                buttons: 1,
                modifier: 0,
            },
        )
        .await
        .unwrap();
    lok_bridge
        .set_client_zoom(
            &state,
            &sink,
            LokSetClientZoomRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                tile_pixel_width: 256,
                tile_pixel_height: 256,
                tile_twip_width: 3840,
                tile_twip_height: 3840,
            },
        )
        .await
        .unwrap();
    let bold_ack = lok_bridge
        .post_uno_command(
            &state,
            &sink,
            LokPostUnoCommandRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                command: ".uno:Bold".to_owned(),
                arguments_json: None,
            },
        )
        .await
        .unwrap();
    assert!(bold_ack.ok);
    let evts = drain_events(&mut event_rx);
    assert!(
        evts.iter().any(|(name, payload)| {
            *name == EVENT_LOK_STATE_CHANGED
                && payload["command"] == ".uno:Bold"
                && payload["document_session_id"] == docx_doc_id.to_string()
        }),
        "expected veil://lok-state-changed for .uno:Bold, got {evts:?}"
    );

    // Dangerous UNO commands MUST fail closed with SecurityPolicyViolation!
    for dangerous in [
        ".uno:SaveAs",
        ".uno:Print",
        ".uno:ExportToPDF",
        ".uno:RunMacro",
        ".uno:OpenHyperlinkOnCursor",
    ] {
        let err = lok_bridge
            .post_uno_command(
                &state,
                &sink,
                LokPostUnoCommandRequest {
                    document_session_id: docx_doc_id,
                    expected_session_id: Some(session_id),
                    command: dangerous.to_owned(),
                    arguments_json: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, DesktopError::SecurityPolicyViolation(_)),
            "expected SecurityPolicyViolation for {dangerous}, got {err:?}"
        );
    }

    // --- 2. Calc (.xlsx) ---
    let xlsx_open = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(xlsx_res),
                device_id: None,
                passphrase: Some(SecretText::new("alice-keystore-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let xlsx_doc_id = xlsx_open.document.document_session_id;
    assert_eq!(xlsx_open.format, LokDocumentFormat::Xlsx);
    assert_eq!(xlsx_open.metadata.doc_type, LokDocumentType::Spreadsheet);
    assert!(xlsx_open.purged_previous_sessions >= 1);

    let _ = drain_events(&mut event_rx);
    lok_bridge
        .set_cell_formula(
            &state,
            &sink,
            LokSetCellFormulaRequest {
                document_session_id: xlsx_doc_id,
                expected_session_id: Some(session_id),
                cell_address: Some("A3".to_owned()),
                formula: SecretText::new("=SUM(A1:A2)"),
            },
        )
        .await
        .unwrap();
    let calc_evts = drain_events(&mut event_rx);
    assert!(
        calc_evts
            .iter()
            .any(|(n, p)| *n == EVENT_LOK_CELL_ADDRESS && p["cell_address"] == "A3"),
        "expected veil://lok-cell-address for A3, got {calc_evts:?}"
    );
    assert!(
        calc_evts
            .iter()
            .any(|(n, p)| *n == EVENT_LOK_CELL_FORMULA && p["formula"] == "=SUM(A1:A2)"),
        "expected veil://lok-cell-formula for =SUM(A1:A2), got {calc_evts:?}"
    );

    // --- 3. Impress (.pptx) ---
    let pptx_open = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(pptx_res),
                device_id: None,
                passphrase: Some(SecretText::new("alice-keystore-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let pptx_doc_id = pptx_open.document.document_session_id;
    assert_eq!(pptx_open.format, LokDocumentFormat::Pptx);
    assert_eq!(pptx_open.metadata.doc_type, LokDocumentType::Presentation);
    assert_eq!(pptx_open.metadata.parts.len(), 2);

    let prev0 = lok_bridge
        .render_part_preview(
            &state,
            LokRenderPartPreviewRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                max_width_px: 160,
                max_height_px: 120,
            },
        )
        .await
        .unwrap();
    let prev1 = lok_bridge
        .render_part_preview(
            &state,
            LokRenderPartPreviewRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 1,
                max_width_px: 160,
                max_height_px: 120,
            },
        )
        .await
        .unwrap();
    let enc0 = encode_tile_binary_payload(&prev0, MAX_PREVIEW_DIMENSION_PX).unwrap();
    let enc1 = encode_tile_binary_payload(&prev1, MAX_PREVIEW_DIMENSION_PX).unwrap();
    assert_ne!(
        enc0, enc1,
        "distinct Impress slides must produce distinct previews"
    );

    let _ = drain_events(&mut event_rx);
    let switched = lok_bridge
        .set_part(
            &state,
            &sink,
            LokSetPartRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(switched.active_part, 1);
    let pptx_evts = drain_events(&mut event_rx);
    assert!(
        pptx_evts
            .iter()
            .any(|(n, p)| *n == EVENT_LOK_PARTS_CHANGED && p["active_part"] == 1)
    );

    // Explicit close scrubs worker, channel, and document session cleanly
    let closed = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: pptx_doc_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.editor_session_closed);
    assert!(closed.io_channel_closed);
    assert!(closed.document_session_closed);
    assert!(lok_bridge.active_document_session_id().is_none());
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(state.open_document_session_count(), 0);
}

// ---------------------------------------------------------------------------
// Test 3: Watermark Tamper, Display-Capture Loss, Expiry, Lock & Logout Teardown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lok_security_expiry_watermark_tamper_display_loss_lock_logout_teardown() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-sec");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-sec@veil.test",
            "AliceSecPass!99",
            "dev-sec-1",
            "sec-pass-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "SecWS")
        .await;
    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "sec-pass-99",
            &alice_totp,
            "secret.docx",
            "secret.docx",
            &build_real_docx_fixture("Top Secret"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-sec@veil.test",
            "AliceSecPass!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, mut event_rx) = ChannelLokEventSink::pair();

    // 3A. Mandatory #44 watermark tamper -> immediately kills worker & closes channel!
    let open1 = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("sec-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc1 = open1.document.document_session_id;
    assert_eq!(lok_bridge.active_document_session_id(), Some(doc1));
    let _ = drain_events(&mut event_rx);

    report_watermark_fail_closed_inner(
        &state,
        &state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc1,
            reason: "mutation_observer_canvas_tamper".to_owned(),
        },
    )
    .unwrap();
    assert!(
        lok_bridge.active_document_session_id().is_none(),
        "watermark tamper hook MUST immediately kill LOK worker"
    );
    assert_eq!(editor_io.active_channel_count(), 0);
    assert!(
        lok_bridge
            .poll_events(
                &state,
                &sink,
                LokDocumentSessionRefRequest {
                    document_session_id: doc1,
                    expected_session_id: Some(session_id),
                },
            )
            .await
            .is_err()
    );
    assert!(
        drain_events(&mut event_rx).is_empty(),
        "zero veil://lok-* events may leak after watermark tamper"
    );
    let _ = state.close_document_session(doc1);

    // 3B. Display-capture protection loss -> immediately kills worker!
    let open2 = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("sec-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        lok_bridge.active_document_session_id(),
        Some(open2.document.document_session_id)
    );
    let _ = state.purge_documents_for_display_protection_loss();
    assert!(
        lok_bridge.active_document_session_id().is_none(),
        "display-capture loss MUST immediately kill LOK worker"
    );

    // 3C. Capability-claim expiration -> fails closed and kills worker!
    let open3 = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("sec-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc3 = open3.document.document_session_id;
    h.clock.advance_secs(200); // > 180s capability_claim_ttl_secs
    let expired_err = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc3,
                expected_session_id: Some(session_id),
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
        .unwrap_err();
    assert!(
        matches!(
            expired_err,
            DesktopError::CapabilityDenied(_) | DesktopError::SecurityPolicyViolation(_)
        ),
        "expected expiry rejection, got {expired_err:?}"
    );
    assert!(
        lok_bridge.active_document_session_id().is_none(),
        "claim expiry MUST kill active LOK worker"
    );

    // 3D. lock_session -> kills worker via session_purge_registry!
    let open4 = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("sec-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        lok_bridge.active_document_session_id(),
        Some(open4.document.document_session_id)
    );
    let _ = state.lock_session();
    assert!(
        lok_bridge.active_document_session_id().is_none(),
        "lock_session MUST kill active LOK worker"
    );
}

// ---------------------------------------------------------------------------
// Test 4: lok_save_document (Fresh Nonces, DEK Rotation, HTTP 404 Prune vs 403 Abort)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CollaboratorStatusIntercept {
    upstream: String,
    http: Client,
    target_user_id: String,
    forced_status: Arc<AtomicU16>,
}

async fn proxy_handler(
    AxumState(st): AxumState<CollaboratorStatusIntercept>,
    req: Request,
) -> Response {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();
    let forced = st.forced_status.load(Ordering::SeqCst);
    if forced != 0
        && path_and_query.contains("/devices/public-keys")
        && path_and_query.contains(&st.target_user_id)
    {
        let status = AxumStatusCode::from_u16(forced).unwrap_or(AxumStatusCode::FORBIDDEN);
        let code = if forced == 404 {
            "not_found"
        } else {
            "forbidden"
        };
        return (
            status,
            axum::Json(json!({ "code": code, "message": "injected collaborator lookup status" })),
        )
            .into_response();
    }

    let method = req.method().clone();
    let headers = req.headers().clone();
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let upstream_url = format!("{}{path_and_query}", st.upstream);
    let mut builder = st.http.request(method, upstream_url);
    for (k, v) in &headers {
        if k != axum::http::header::HOST {
            builder = builder.header(k, v);
        }
    }
    let upstream_resp = builder.body(body_bytes).send().await.unwrap();
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let mut out = Response::builder().status(status);
    for (k, v) in &resp_headers {
        if k != axum::http::header::TRANSFER_ENCODING {
            out = out.header(k, v);
        }
    }
    out.body(Body::from(resp_bytes)).unwrap()
}

#[tokio::test]
async fn lok_save_document_fresh_nonces_key_rotation_and_http_404_vs_403_handling() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cfg = h.work_dir.path().join("alice-save");
    let bob_cfg = h.work_dir.path().join("bob-save");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();

    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-save@veil.test",
            "AliceSavePass!99",
            "dev-alice-save",
            "alice-save-ks-99",
        )
        .await;
    let (bob_id, _bob_totp) = h
        .provision_user(
            &bob_cfg,
            "bob-save@veil.test",
            "BobSavePass!99",
            "dev-bob-save",
            "bob-save-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "SaveWS")
        .await;
    h.assign_role(&mut admin, &ws_id, &bob_id, "editor").await;

    let (docx_res, initial_blob_id) = h
        .upload_restricted_document(
            &alice_cfg,
            &ws_id,
            "alice-save-ks-99",
            &alice_totp,
            "contract.docx",
            "contract.docx",
            &build_real_docx_fixture("Contract v1"),
        )
        .await;

    // Share document with Bob so Bob is an active collaborator on veil-server.
    h.advance_totp_window();
    let share_totp = h.generate_totp_code(&alice_totp);
    let mut share_in =
        ScriptedSecretInput::from_stdin_lines(["alice-save-ks-99".to_owned(), share_totp]);
    let _ = h
        .run_cli(
            &alice_cfg,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &docx_res,
                "--recipient-user",
                &bob_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // Spin up intercepting proxy for Bob's collaborator device-key lookups.
    let forced_status = Arc::new(AtomicU16::new(0));
    let proxy_state = CollaboratorStatusIntercept {
        upstream: h.server_url.clone(),
        http: Client::new(),
        target_user_id: bob_id.clone(),
        forced_status: Arc::clone(&forced_status),
    };
    let proxy_router = Router::new()
        .fallback(any(proxy_handler))
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let state = h.desktop_state_with_server_url(&alice_cfg, &format!("http://{proxy_addr}"));
    let session_id = h
        .login_desktop(
            &state,
            "alice-save@veil.test",
            "AliceSavePass!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let opened = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("alice-save-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    // 4A. Standard save with fresh CSPRNG nonces
    let backend = h.nextcloud_backend();
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    backend.mount_workspace(&storage_ws).await.unwrap();
    let initial_ct = backend
        .get_blob(&BlobAddress::new(
            storage_ws.clone(),
            BlobId::new(&initial_blob_id).unwrap(),
        ))
        .await
        .unwrap()
        .stream
        .collect_all()
        .await
        .unwrap();

    lok_bridge
        .post_key(
            &state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: doc_id,
                expected_session_id: Some(session_id),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'X'),
                key_code: 0,
            },
        )
        .await
        .unwrap();

    let save1 = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                device_id: None,
                passphrase: Some(SecretText::new("alice-save-ks-99")),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!save1.rotated);
    assert!(save1.nonce_refreshed);
    assert_eq!(save1.key_version, 1);

    let after_save1_ct = backend
        .get_blob(&BlobAddress::new(
            storage_ws.clone(),
            BlobId::new(&save1.opaque_blob_id).unwrap(),
        ))
        .await
        .unwrap()
        .stream
        .collect_all()
        .await
        .unwrap();
    assert_ne!(
        initial_ct, after_save1_ct,
        "ciphertext & nonces MUST change on save"
    );

    // 4B. HTTP 403 on collaborator key lookup during key rotation -> MUST abort fail-closed!
    forced_status.store(403, Ordering::SeqCst);
    let err_403 = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                device_id: None,
                passphrase: Some(SecretText::new("alice-save-ks-99")),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_403, DesktopError::Server { status: 403, .. }),
        "HTTP 403 collaborator lookup MUST abort key-rotating save fail-closed, got {err_403:?}"
    );
    // Worker still active because save aborted cleanly before commit.
    assert_eq!(lok_bridge.active_document_session_id(), Some(doc_id));

    // 4C. HTTP 404 on collaborator key lookup -> prunes stale collaborator and rotates DEK cleanly!
    forced_status.store(404, Ordering::SeqCst);
    let save_rot = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                device_id: None,
                passphrase: Some(SecretText::new("alice-save-ks-99")),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(save_rot.rotated);
    assert_eq!(save_rot.previous_key_version, 1);
    assert_eq!(save_rot.key_version, 2);
    assert_ne!(save_rot.previous_opaque_blob_id, save_rot.opaque_blob_id);
    assert!(save_rot.closed_after_save);
    assert!(
        lok_bridge.active_document_session_id().is_none(),
        "close_after_save MUST terminate and reap LOK worker"
    );
}

// ---------------------------------------------------------------------------
// Test 5: Real `veil-lok-worker --mock` Binary via `veil-sandbox::SandboxExecutor`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lok_sandboxed_mock_binary_process_spawn_and_reap() {
    let Ok(worker_bin) = discover_worker_binary(None, None) else {
        // When `cargo test -p veil-desktop` is run in isolation without first running
        // `cargo build --workspace` or `cargo build -p veil-lok-worker --bins`, skip cleanly.
        // In CI (`build-and-test` runs `cargo build --workspace` first) and `lok-worker-real-integration`,
        // `veil-lok-worker` binary is ALWAYS present and exercised!
        let require_real = std::env::var(REQUIRE_REAL_ENV)
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        assert!(
            !require_real,
            "{REQUIRE_REAL_ENV}=1 is set, but `veil-lok-worker` binary was not built/found"
        );
        return;
    };

    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-bin");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-bin@veil.test",
            "AliceBinPass!99",
            "dev-bin-1",
            "bin-pass-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "BinWS")
        .await;
    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "bin-pass-99",
            &alice_totp,
            "bin.docx",
            "bin.docx",
            &build_real_docx_fixture("Sandboxed Binary Test"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-bin@veil.test",
            "AliceBinPass!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            worker_bin_override: Some(worker_bin),
            launch_mode: LokWorkerLaunchMode::MockSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let opened = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("bin-pass-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    let worker_pid = lok_bridge.active_worker_pid();
    assert!(
        worker_pid.is_some(),
        "real sandboxed veil-lok-worker --mock process must expose an OS PID"
    );

    let tile = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile.rgba_bytes, "sandboxed mock binary tile");

    let closed = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: doc_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.editor_session_closed);
    assert!(lok_bridge.active_worker_pid().is_none());
}

// ---------------------------------------------------------------------------
// Test 6: REAL LibreOfficeKit End-to-End Integration (`.docx`, `.xlsx`, `.pptx`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lok_real_libreofficekit_docx_xlsx_pptx_end_to_end_render_edit_save_teardown() {
    let require_real =
        std::env::var(REQUIRE_REAL_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let program_dir = match std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV) {
        Some(val) if !val.is_empty() => {
            let p = PathBuf::from(val);
            assert!(
                validate_libreoffice_program_dir(&p).is_ok(),
                "{VEIL_LOK_PROGRAM_PATH_ENV}={} is not a valid LibreOfficeKit program dir",
                p.display()
            );
            p
        }
        _ => {
            assert!(
                !require_real,
                "{REQUIRE_REAL_ENV}=1 is set, but {VEIL_LOK_PROGRAM_PATH_ENV} is unset"
            );
            return;
        }
    };

    let worker_bin = discover_worker_binary(None, None).expect(
        "veil-lok-worker binary must be built (`cargo build -p veil-lok-worker --bins`) for real LOK test",
    );

    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-real-lok");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-reallok@veil.test",
            "AliceRealLok!99",
            "dev-reallok-1",
            "reallok-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "RealLokWS")
        .await;

    let canary_docx = "VEIL_DESKTOP_REAL_DOCX_CANARY_97";
    let canary_xlsx = "VEIL_DESKTOP_REAL_XLSX_CANARY_97";
    let canary_pptx = "VEIL_DESKTOP_REAL_PPTX_CANARY_97";

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "reallok-ks-99",
            &alice_totp,
            "real_doc.docx",
            "office/real_doc.docx",
            &build_real_docx_fixture(canary_docx),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "reallok-ks-99",
            &alice_totp,
            "real_sheet.xlsx",
            "office/real_sheet.xlsx",
            &build_real_xlsx_fixture(canary_xlsx),
        )
        .await;
    let (pptx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "reallok-ks-99",
            &alice_totp,
            "real_deck.pptx",
            "office/real_deck.pptx",
            &build_real_pptx_fixture(canary_pptx),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-reallok@veil.test",
            "AliceRealLok!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            worker_bin_override: Some(worker_bin),
            program_dir_override: Some(program_dir),
            launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, mut event_rx) = ChannelLokEventSink::pair();

    let status = lok_bridge.runtime_status();
    assert!(
        status.available,
        "real LOK runtime status must report available: {status:?}"
    );
    assert!(status.worker_binary_available);

    let cfg_before = snapshot_tree(&alice_cfg);

    // --- Real .docx: render tile, edit text + Bold, block SaveAs, save back to blind storage ---
    let open_docx = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("reallok-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_doc_id = open_docx.document.document_session_id;
    assert_eq!(open_docx.metadata.doc_type, LokDocumentType::Text);

    let docx_tile = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 512,
                canvas_height_px: 512,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 7680,
                tile_height_twips: 7680,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&docx_tile.rgba_bytes, "real LOK docx tile");

    lok_bridge
        .post_uno_command(
            &state,
            &sink,
            LokPostUnoCommandRequest {
                document_session_id: docx_doc_id,
                expected_session_id: Some(session_id),
                command: ".uno:Bold".to_owned(),
                arguments_json: None,
            },
        )
        .await
        .unwrap();
    for ch in " EDITED97".chars() {
        lok_bridge
            .post_key(
                &state,
                &sink,
                LokPostKeyRequest {
                    document_session_id: docx_doc_id,
                    expected_session_id: Some(session_id),
                    event_type: LokKeyEventType::KeyInput,
                    char_code: ch as i32,
                    key_code: 0,
                },
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        lok_bridge
            .post_uno_command(
                &state,
                &sink,
                LokPostUnoCommandRequest {
                    document_session_id: docx_doc_id,
                    expected_session_id: Some(session_id),
                    command: ".uno:SaveAs".to_owned(),
                    arguments_json: None,
                },
            )
            .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    let saved_docx = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: docx_doc_id,
                device_id: None,
                passphrase: Some(SecretText::new("reallok-ks-99")),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(saved_docx.plaintext_bytes > 500);
    // Verify decrypted round-trip bytes inside DesktopAppState contain a valid DOCX with our text
    let (_, _, _, saved_xml) = state
        .with_editable_document_plaintext(docx_doc_id, Some(session_id), |_, bytes| {
            let xml = read_zip_entry(bytes, "word/document.xml").map_err(DesktopError::Runtime)?;
            Ok(String::from_utf8_lossy(&xml).into_owned())
        })
        .unwrap();
    assert!(
        saved_xml.contains(canary_docx),
        "saved real DOCX must preserve original canary"
    );
    assert!(
        saved_xml.contains("EDITED97"),
        "saved real DOCX must contain typed edit `EDITED97`"
    );

    // --- Real .xlsx: render tile, evaluate =SUM(A1:A2) -> 30, save ---
    let open_xlsx = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(xlsx_res),
                device_id: None,
                passphrase: Some(SecretText::new("reallok-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let xlsx_doc_id = open_xlsx.document.document_session_id;
    assert_eq!(open_xlsx.metadata.doc_type, LokDocumentType::Spreadsheet);

    let xlsx_tile = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: xlsx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 512,
                canvas_height_px: 512,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 7680,
                tile_height_twips: 7680,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&xlsx_tile.rgba_bytes, "real LOK xlsx tile");

    lok_bridge
        .set_cell_formula(
            &state,
            &sink,
            LokSetCellFormulaRequest {
                document_session_id: xlsx_doc_id,
                expected_session_id: Some(session_id),
                cell_address: Some("A3".to_owned()),
                formula: SecretText::new("=SUM(A1:A2)"),
            },
        )
        .await
        .unwrap();
    let _ = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: xlsx_doc_id,
                device_id: None,
                passphrase: Some(SecretText::new("reallok-ks-99")),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    let (_, _, _, sheet_xml) = state
        .with_editable_document_plaintext(xlsx_doc_id, Some(session_id), |_, bytes| {
            let xml =
                read_zip_entry(bytes, "xl/worksheets/sheet1.xml").map_err(DesktopError::Runtime)?;
            Ok(String::from_utf8_lossy(&xml).into_owned())
        })
        .unwrap();
    assert!(
        sheet_xml.contains("SUM(A1:A2)") && sheet_xml.contains(">30<"),
        "real Calc save must persist =SUM(A1:A2) evaluated to 30; got: {sheet_xml}"
    );

    // --- Real .pptx: slide preview thumbnails & set_part switching ---
    let open_pptx = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(pptx_res),
                device_id: None,
                passphrase: Some(SecretText::new("reallok-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let pptx_doc_id = open_pptx.document.document_session_id;
    assert_eq!(open_pptx.metadata.doc_type, LokDocumentType::Presentation);
    assert_eq!(open_pptx.metadata.parts.len(), 2);

    let slide0_prev = lok_bridge
        .render_part_preview(
            &state,
            LokRenderPartPreviewRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                max_width_px: 256,
                max_height_px: 192,
            },
        )
        .await
        .unwrap();
    let slide1_prev = lok_bridge
        .render_part_preview(
            &state,
            LokRenderPartPreviewRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 1,
                max_width_px: 256,
                max_height_px: 192,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&slide0_prev.rgba_bytes, "real LOK pptx slide 0");
    assert_non_uniform_rgba(&slide1_prev.rgba_bytes, "real LOK pptx slide 1");
    assert_ne!(
        slide0_prev.rgba_bytes.as_slice(),
        slide1_prev.rgba_bytes.as_slice(),
        "real LOK slides 1 & 2 must render distinct pixel thumbnails"
    );

    let switched = lok_bridge
        .set_part(
            &state,
            &sink,
            LokSetPartRequest {
                document_session_id: pptx_doc_id,
                expected_session_id: Some(session_id),
                part: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(switched.active_part, 1);

    let closed = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: pptx_doc_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.editor_session_closed);
    assert!(lok_bridge.active_document_session_id().is_none());
    let _ = drain_events(&mut event_rx);

    // Zero plaintext files leaked into config_dir or blind storage!
    let cfg_after = snapshot_tree(&alice_cfg);
    assert_eq!(
        cfg_before, cfg_after,
        "no stray files written into config_dir"
    );
    for (rel, _) in snapshot_tree(h.sync_root.path()) {
        let raw = fs::read(h.sync_root.path().join(&rel)).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.contains(canary_docx),
            "plaintext canary leaked into blind storage"
        );
        assert!(
            !text.contains(canary_xlsx),
            "plaintext canary leaked into blind storage"
        );
        assert!(
            !text.contains(canary_pptx),
            "plaintext canary leaked into blind storage"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 7: REAL LibreOfficeKit under OsPipeOnly — Zero Host Plaintext Leak
// ---------------------------------------------------------------------------

fn snapshot_ephemeral_lok_entries(dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("vlok-") || name.starts_with("vh-") {
            out.insert(name, entry.path());
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn assert_linux_pid_reaped(pid: u32) {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let mut reaped = !proc_dir.exists();
    if !reaped {
        for _ in 0..20 {
            if !proc_dir.exists() {
                reaped = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    assert!(
        reaped,
        "veil-lok-worker PID {pid} must be completely reaped (not alive or zombie in /proc)"
    );
}

#[tokio::test]
async fn lok_real_libreofficekit_ospipe_fallback_zero_host_plaintext_leak_on_close_and_force_kill()
{
    let require_real =
        std::env::var(REQUIRE_REAL_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let program_dir = match std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV) {
        Some(val) if !val.is_empty() => {
            let p = PathBuf::from(val);
            assert!(
                validate_libreoffice_program_dir(&p).is_ok(),
                "{VEIL_LOK_PROGRAM_PATH_ENV}={} is not a valid LibreOfficeKit program dir",
                p.display()
            );
            p
        }
        _ => {
            assert!(
                !require_real,
                "{REQUIRE_REAL_ENV}=1 is set, but {VEIL_LOK_PROGRAM_PATH_ENV} is unset"
            );
            return;
        }
    };

    let worker_bin = discover_worker_binary(None, None).expect(
        "veil-lok-worker binary must be built (`cargo build -p veil-lok-worker --bins`) for real LOK test",
    );

    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-ospipe-real-lok");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-ospipe@veil.test",
            "AliceOsPipe!99",
            "dev-ospipe-1",
            "ospipe-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "OsPipeWS")
        .await;

    let canary_close = "VEIL_OSPIPE_CLOSE_ZERO_LEAK_CANARY_9701";
    let canary_kill = "VEIL_OSPIPE_SIGKILL_ZERO_LEAK_CANARY_9702";
    let (docx_close_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "ospipe-ks-99",
            &alice_totp,
            "ospipe_close.docx",
            "office/ospipe_close.docx",
            &build_real_docx_fixture(canary_close),
        )
        .await;
    let (docx_kill_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "ospipe-ks-99",
            &alice_totp,
            "ospipe_kill.docx",
            "office/ospipe_kill.docx",
            &build_real_docx_fixture(canary_kill),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-ospipe@veil.test",
            "AliceOsPipe!99",
            &alice_totp,
        )
        .await;

    // Force OsPipeOnly posture (simulating Linux without userns / macOS / Windows non-tmpfs tier).
    let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
    let ospipe_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        },
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "forced OsPipeOnly for zero-leak teardown regression test".to_owned(),
            },
            details: "OsPipeOnly regression posture".to_owned(),
        },
        Some(fallback),
    ));

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            worker_bin_override: Some(worker_bin),
            program_dir_override: Some(program_dir),
            launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        ospipe_posture,
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, _event_rx) = ChannelLokEventSink::pair();

    let shm_dir = primary_ephemeral_scratch_dir();
    let tmp_dir = std::env::temp_dir();
    let shm_before = snapshot_ephemeral_lok_entries(shm_dir);
    let tmp_before = snapshot_ephemeral_lok_entries(&tmp_dir);

    // --- Part A: Normal lok_close_document under OsPipeOnly ---
    let open_close = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_close_res),
                device_id: None,
                passphrase: Some(SecretText::new("ospipe-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(open_close.sandbox_tier, SandboxConfinementTier::OsPipeOnly);
    let close_doc_id = open_close.document.document_session_id;
    let close_pid = lok_bridge
        .active_worker_pid()
        .expect("real OsPipeOnly worker must expose OS PID");
    assert!(close_pid > 0);

    let tile = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: close_doc_id,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 256,
                canvas_height_px: 256,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 3840,
                tile_height_twips: 3840,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile.rgba_bytes, "real LOK OsPipeOnly close tile");

    let closed = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: close_doc_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.editor_session_closed);
    assert!(lok_bridge.active_worker_pid().is_none());
    #[cfg(target_os = "linux")]
    assert_linux_pid_reaped(close_pid);

    let shm_after_close = snapshot_ephemeral_lok_entries(shm_dir);
    let tmp_after_close = snapshot_ephemeral_lok_entries(&tmp_dir);
    assert_eq!(
        shm_before, shm_after_close,
        "normal close under OsPipeOnly MUST leave zero vlok-*/vh-* entries in /dev/shm"
    );
    assert_eq!(
        tmp_before, tmp_after_close,
        "normal close under OsPipeOnly MUST leave zero vlok-*/vh-* entries in temp_dir"
    );

    // --- Part B: Emergency SIGKILL teardown (`lock_session`) under OsPipeOnly ---
    let open_kill = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(docx_kill_res),
                device_id: None,
                passphrase: Some(SecretText::new("ospipe-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(open_kill.sandbox_tier, SandboxConfinementTier::OsPipeOnly);
    let kill_pid = lok_bridge
        .active_worker_pid()
        .expect("second real OsPipeOnly worker must expose OS PID");
    assert!(kill_pid > 0);

    let _ = state.lock_session();
    assert!(lok_bridge.active_worker_pid().is_none());
    #[cfg(target_os = "linux")]
    assert_linux_pid_reaped(kill_pid);

    let shm_after_kill = snapshot_ephemeral_lok_entries(shm_dir);
    let tmp_after_kill = snapshot_ephemeral_lok_entries(&tmp_dir);
    assert_eq!(
        shm_before, shm_after_kill,
        "emergency lock_session (SIGKILL) under OsPipeOnly MUST leave zero vlok-*/vh-* entries in /dev/shm"
    );
    assert_eq!(
        tmp_before, tmp_after_kill,
        "emergency lock_session (SIGKILL) under OsPipeOnly MUST leave zero vlok-*/vh-* entries in temp_dir"
    );
}

#[tokio::test]
async fn lok_open_document_async_cancellation_closes_fresh_session_and_wipes_scratch() {
    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-cancel-mock");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-cancel@veil.test",
            "AliceCancel!99",
            "dev-cancel-1",
            "cancel-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "CancelWS")
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "cancel-ks-99",
            &alice_totp,
            "cancel_mid_spawn.docx",
            "office/cancel_mid_spawn.docx",
            &build_real_docx_fixture("VEIL_CANCEL_ALWAYS_RUN_CANARY_9703"),
        )
        .await;

    let state = Arc::new(h.desktop_state(&alice_cfg));
    let session_id = h
        .login_desktop(
            &state,
            "alice-cancel@veil.test",
            "AliceCancel!99",
            &alice_totp,
        )
        .await;
    assert_eq!(state.open_document_session_count(), 0);

    let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
    let ospipe_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        },
        SandboxHostPosture {
            platform: SandboxPlatform::current(),
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "test".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "forced OsPipeOnly for async cancellation test".to_owned(),
            },
            details: "OsPipeOnly async cancellation test".to_owned(),
        },
        Some(fallback),
    ));

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    #[cfg(unix)]
    let (lok_cfg, shm_dir) = {
        use std::os::unix::fs::PermissionsExt as _;

        // Create a deterministic slow fake worker script + valid dummy program dir so this
        // always-run test reliably catches `open_document` mid-spawn inside `spawn_blocking`
        // with a real host-allocated `vh-*` scratch dir containing plaintext!
        let fake_prog = h.work_dir.path().join("fake-lo-program");
        fs::create_dir_all(&fake_prog).unwrap();
        let (_, merged_name) = veil_lok_worker::platform_lok_library_names();
        fs::write(fake_prog.join(merged_name), vec![0x7Fu8; 256]).unwrap();

        let slow_worker = h.work_dir.path().join("slow-fake-lok-worker");
        fs::write(
            &slow_worker,
            "#!/bin/sh\nif [ -n \"$VEIL_LOK_SCRATCH_DIR\" ]; then\n  printf 'PLAINTEXT_CANARY' > \"$VEIL_LOK_SCRATCH_DIR/canary.docx\"\nfi\nsleep 0.35\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&slow_worker, fs::Permissions::from_mode(0o755)).unwrap();

        (
            LokBridgeConfig {
                worker_bin_override: Some(slow_worker),
                program_dir_override: Some(fake_prog),
                launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
                io_timeout: std::time::Duration::from_secs(2),
                ..LokBridgeConfig::default()
            },
            primary_ephemeral_scratch_dir(),
        )
    };

    #[cfg(not(unix))]
    let (lok_cfg, shm_dir) = (
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        primary_ephemeral_scratch_dir(),
    );

    let lok_bridge = Arc::new(LokBridgeManager::with_config(lok_cfg, ospipe_posture));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, _event_rx) = ChannelLokEventSink::pair();

    let tmp_dir = std::env::temp_dir();
    let shm_before = snapshot_ephemeral_lok_entries(shm_dir);
    let tmp_before = snapshot_ephemeral_lok_entries(&tmp_dir);

    let bridge_clone = Arc::clone(&lok_bridge);
    let state_clone = Arc::clone(&state);
    let editor_io_clone = Arc::clone(&editor_io);
    let open_task = tokio::spawn(async move {
        bridge_clone
            .open_document(
                &state_clone,
                &editor_io_clone,
                &sink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id),
                    resource_id: Some(docx_res),
                    device_id: None,
                    passphrase: Some(SecretText::new("cancel-ks-99")),
                    expected_session_id: Some(session_id),
                    close_previous_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
    });

    // Wait until the freshly opened doc session (and on Unix, `vh-*` scratch dir) appears, then abort!
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let saw_doc = state.open_document_session_count() > 0;
        let saw_vh = snapshot_ephemeral_lok_entries(shm_dir) != shm_before
            || snapshot_ephemeral_lok_entries(&tmp_dir) != tmp_before;
        if (cfg!(unix) && saw_vh)
            || (!cfg!(unix) && saw_doc)
            || std::time::Instant::now() >= deadline
        {
            break;
        }
        if cfg!(unix) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        } else {
            tokio::task::yield_now().await;
        }
    }

    open_task.abort();
    let join_res = open_task.await;
    assert!(
        !matches!(join_res, Ok(Ok(_))),
        "open_task completed before abort() fired; cancellation was not exercised"
    );

    // Wait for `spawn_blocking` teardown to settle and assert zero leaked scratch dirs or doc sessions.
    let settle_deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while std::time::Instant::now() < settle_deadline {
        let shm_now = snapshot_ephemeral_lok_entries(shm_dir);
        let tmp_now = snapshot_ephemeral_lok_entries(&tmp_dir);
        if shm_now == shm_before
            && tmp_now == tmp_before
            && state.open_document_session_count() == 0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    assert_eq!(
        state.open_document_session_count(),
        0,
        "aborting open_document mid-spawn MUST close freshly opened ActiveDocumentSession via RAII guard"
    );
    assert!(lok_bridge.active_worker_pid().is_none());
    assert_eq!(
        shm_before,
        snapshot_ephemeral_lok_entries(shm_dir),
        "aborting open_document mid-spawn MUST leave zero leaked vh-*/vlok-* entries in /dev/shm"
    );
    assert_eq!(
        tmp_before,
        snapshot_ephemeral_lok_entries(&tmp_dir),
        "aborting open_document mid-spawn MUST leave zero leaked vh-*/vlok-* entries in temp_dir"
    );
}

#[tokio::test]
async fn lok_real_libreofficekit_ospipe_async_cancellation_mid_spawn_zero_leak() {
    let require_real =
        std::env::var(REQUIRE_REAL_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let program_dir = match std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV) {
        Some(val) if !val.is_empty() => {
            let p = PathBuf::from(val);
            assert!(
                validate_libreoffice_program_dir(&p).is_ok(),
                "{VEIL_LOK_PROGRAM_PATH_ENV}={} is not a valid LibreOfficeKit program dir",
                p.display()
            );
            p
        }
        _ => {
            assert!(
                !require_real,
                "{REQUIRE_REAL_ENV}=1 is set, but {VEIL_LOK_PROGRAM_PATH_ENV} is unset"
            );
            return;
        }
    };

    let worker_bin = discover_worker_binary(None, None).expect(
        "veil-lok-worker binary must be built (`cargo build -p veil-lok-worker --bins`) for real LOK test",
    );

    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-ospipe-cancel-real");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-ospipe-cancel@veil.test",
            "AliceCancelReal!99",
            "dev-cancel-real-1",
            "cancel-real-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(
            &mut admin,
            &alice_id,
            &alice_cfg,
            &alice_totp,
            "OsPipeCancelWS",
        )
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "cancel-real-ks-99",
            &alice_totp,
            "ospipe_cancel_real.docx",
            "office/ospipe_cancel_real.docx",
            &build_real_docx_fixture("VEIL_OSPIPE_REAL_CANCEL_CANARY_9704"),
        )
        .await;

    let state = Arc::new(h.desktop_state(&alice_cfg));
    let session_id = h
        .login_desktop(
            &state,
            "alice-ospipe-cancel@veil.test",
            "AliceCancelReal!99",
            &alice_totp,
        )
        .await;
    assert_eq!(state.open_document_session_count(), 0);

    let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
    let ospipe_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        },
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "forced OsPipeOnly for real-LOK mid-spawn abort regression test"
                    .to_owned(),
            },
            details: "OsPipeOnly real-LOK cancel regression".to_owned(),
        },
        Some(fallback),
    ));

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            worker_bin_override: Some(worker_bin),
            program_dir_override: Some(program_dir),
            launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        ospipe_posture,
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, _event_rx) = ChannelLokEventSink::pair();

    let shm_dir = primary_ephemeral_scratch_dir();
    let tmp_dir = std::env::temp_dir();
    let shm_before = snapshot_ephemeral_lok_entries(shm_dir);
    let tmp_before = snapshot_ephemeral_lok_entries(&tmp_dir);

    let bridge_clone = Arc::clone(&lok_bridge);
    let state_clone = Arc::clone(&state);
    let editor_io_clone = Arc::clone(&editor_io);
    let open_task = tokio::spawn(async move {
        bridge_clone
            .open_document(
                &state_clone,
                &editor_io_clone,
                &sink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id),
                    resource_id: Some(docx_res),
                    device_id: None,
                    passphrase: Some(SecretText::new("cancel-real-ks-99")),
                    expected_session_id: Some(session_id),
                    close_previous_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
    });

    // Poll `/dev/shm` every 5ms and abort `open_task` immediately once `vh-*` appears!
    let mut saw_vh = false;
    let poll_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < poll_deadline {
        if snapshot_ephemeral_lok_entries(shm_dir) != shm_before
            || snapshot_ephemeral_lok_entries(&tmp_dir) != tmp_before
        {
            saw_vh = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        saw_vh,
        "real LibreOfficeKit OsPipeOnly spawn should allocate a host vh-* scratch dir before abort"
    );

    open_task.abort();
    let join_res = open_task.await;
    assert!(
        join_res.is_err() && join_res.unwrap_err().is_cancelled(),
        "open_task must have been cancelled mid-spawn"
    );

    // Wait for `spawn_blocking` + `SpawnedSupervisor::drop` to finish reaping and wiping.
    let settle_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < settle_deadline {
        if snapshot_ephemeral_lok_entries(shm_dir) == shm_before
            && snapshot_ephemeral_lok_entries(&tmp_dir) == tmp_before
            && state.open_document_session_count() == 0
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    assert_eq!(
        state.open_document_session_count(),
        0,
        "cancelled real-LOK open_document MUST leave 0 open ActiveDocumentSessions"
    );
    assert!(lok_bridge.active_worker_pid().is_none());
    assert_eq!(
        shm_before,
        snapshot_ephemeral_lok_entries(shm_dir),
        "cancelled real-LOK open_document under OsPipeOnly MUST leave zero vh-*/vlok-* entries in /dev/shm"
    );
    assert_eq!(
        tmp_before,
        snapshot_ephemeral_lok_entries(&tmp_dir),
        "cancelled real-LOK open_document under OsPipeOnly MUST leave zero vh-*/vlok-* entries in temp_dir"
    );
}

#[tokio::test]
async fn lok_open_document_returns_initial_events_for_writer_and_calc() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice_initial_events_cfg");
    fs::create_dir_all(&alice_cfg).unwrap();

    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-init-ev@veil.test",
            "AliceInitEv!99",
            "dev_init_ev",
            "init-ev-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(
            &mut admin,
            &alice_id,
            &alice_cfg,
            &alice_totp,
            "LokInitEventsWS",
        )
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "init-ev-ks-99",
            &alice_totp,
            "init.docx",
            "init/init.docx",
            &build_real_docx_fixture("Initial Event Writer Paragraph"),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "init-ev-ks-99",
            &alice_totp,
            "init.xlsx",
            "init/init.xlsx",
            &build_real_xlsx_fixture("Q4"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-init-ev@veil.test",
            "AliceInitEv!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let sink = NoopLokEventSink;

    // 1. Writer open must include initial cursor event in `LokOpenDocumentResponseDto.initial_events`.
    let docx_open = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("init-ev-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_id_str = docx_open.document.document_session_id.to_string();
    assert!(
        !docx_open.initial_events.is_empty(),
        "Writer lok_open_document response MUST include captured initial_events"
    );
    assert!(
        docx_open.initial_events.iter().any(|ev| {
            ev.event == EVENT_LOK_CURSOR
                && ev
                    .payload
                    .get("document_session_id")
                    .and_then(Value::as_str)
                    == Some(docx_id_str.as_str())
        }),
        "Writer initial_events must include veil://lok-cursor scoped to opened doc, got: {:?}",
        docx_open.initial_events
    );

    // 2. Calc open must include initial cursor + cell formula/address events.
    let xlsx_open = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(xlsx_res),
                device_id: None,
                passphrase: Some(SecretText::new("init-ev-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let xlsx_id_str = xlsx_open.document.document_session_id.to_string();
    assert!(
        xlsx_open.initial_events.iter().any(|ev| {
            ev.event == EVENT_LOK_CURSOR
                && ev
                    .payload
                    .get("document_session_id")
                    .and_then(Value::as_str)
                    == Some(xlsx_id_str.as_str())
        }),
        "Calc initial_events must include veil://lok-cursor, got: {:?}",
        xlsx_open.initial_events
    );
    assert!(
        xlsx_open.initial_events.iter().any(|ev| {
            (ev.event == EVENT_LOK_CELL_FORMULA || ev.event == EVENT_LOK_CELL_ADDRESS)
                && ev
                    .payload
                    .get("document_session_id")
                    .and_then(Value::as_str)
                    == Some(xlsx_id_str.as_str())
        }),
        "Calc initial_events must include initial A1 cell formula/address event, got: {:?}",
        xlsx_open.initial_events
    );
}

// ---------------------------------------------------------------------------
// Test 10: Wave 3 Multi-Tab Concurrent LOK Sessions, Isolated Close & Global Purge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lok_multi_tab_concurrent_sessions_isolated_close_and_global_purge() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-multitab");
    fs::create_dir_all(&alice_cfg).unwrap();

    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-multitab@veil.test",
            "AliceMultiTab!99",
            "dev-multitab-1",
            "multitab-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "MultiTabWS")
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "multitab-ks-99",
            &alice_totp,
            "memo.docx",
            "office/memo.docx",
            &build_real_docx_fixture("Multi-tab Writer memo"),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "multitab-ks-99",
            &alice_totp,
            "budget.xlsx",
            "office/budget.xlsx",
            &build_real_xlsx_fixture("Multi-tab Calc sheet"),
        )
        .await;
    let (pptx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "multitab-ks-99",
            &alice_totp,
            "deck.pptx",
            "office/deck.pptx",
            &build_real_pptx_fixture("Multi-tab Impress deck"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-multitab@veil.test",
            "AliceMultiTab!99",
            &alice_totp,
        )
        .await;
    let unlocked = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("multitab-ks-99"),
            device_id: None,
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let (sink, mut event_rx) = ChannelLokEventSink::pair();

    // Open Tab A (.docx) using RAM-only unlocked vault (passphrase: None) + close_previous_sessions: false.
    let open_a = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_a = open_a.document.document_session_id;
    let obs_a = editor_io.channel_purge_observer(doc_a).unwrap();

    // Open Tab B (.xlsx) concurrently with close_previous_sessions: false.
    let open_b = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(xlsx_res.clone()),
                device_id: None,
                passphrase: Some(SecretText::new("multitab-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_b = open_b.document.document_session_id;
    let obs_b = editor_io.channel_purge_observer(doc_b).unwrap();

    assert_eq!(open_b.purged_previous_sessions, 0);
    assert_eq!(lok_bridge.session_count(), 2);
    assert!(lok_bridge.is_document_active(doc_a));
    assert!(lok_bridge.is_document_active(doc_b));
    assert_eq!(lok_bridge.active_document_session_ids().len(), 2);
    assert_eq!(editor_io.active_channel_count(), 2);
    assert_eq!(state.open_document_session_count(), 2);
    let _ = drain_events(&mut event_rx);

    // Interleave edits & tile renders across BOTH concurrent tabs and verify strict event tagging.
    lok_bridge
        .post_key(
            &state,
            &sink,
            LokPostKeyRequest {
                document_session_id: doc_a,
                expected_session_id: Some(session_id),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'A'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    lok_bridge
        .post_uno_command(
            &state,
            &sink,
            LokPostUnoCommandRequest {
                document_session_id: doc_a,
                expected_session_id: Some(session_id),
                command: ".uno:Bold".to_owned(),
                arguments_json: None,
            },
        )
        .await
        .unwrap();
    let doc_a_events = drain_events(&mut event_rx);
    assert_ne!(doc_a_events.len(), 0);
    for (_, payload) in &doc_a_events {
        assert_eq!(
            payload.get("document_session_id").and_then(Value::as_str),
            Some(doc_a.to_string().as_str())
        );
    }

    let tile_a = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_a,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile_a.rgba_bytes, "concurrent tab A tile");

    lok_bridge
        .set_cell_formula(
            &state,
            &sink,
            LokSetCellFormulaRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                cell_address: Some("A3".to_owned()),
                formula: SecretText::new("=SUM(A1:A2)"),
            },
        )
        .await
        .unwrap();
    let doc_b_events = drain_events(&mut event_rx);
    assert_ne!(doc_b_events.len(), 0);
    for (_, payload) in &doc_b_events {
        assert_eq!(
            payload.get("document_session_id").and_then(Value::as_str),
            Some(doc_b.to_string().as_str())
        );
    }
    let tile_b = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile_b.rgba_bytes, "concurrent tab B tile");

    // Single-tab close isolation: close ONLY doc_a; doc_b MUST stay active, renderable, and saveable!
    let closed_a = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: doc_a,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed_a.editor_session_closed);
    assert!(closed_a.document_session_closed);
    assert!(obs_a.is_fully_purged());
    assert!(!obs_b.is_fully_purged());
    assert!(!lok_bridge.is_document_active(doc_a));
    assert!(lok_bridge.is_document_active(doc_b));
    assert_eq!(lok_bridge.session_count(), 1);
    assert_eq!(editor_io.active_channel_count(), 1);
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(lok_bridge.active_document_session_id(), Some(doc_b));

    let err_closed_a = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_a,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_closed_a,
        DesktopError::DocumentSessionNotFound(id) if id == doc_a
    ));

    // Sibling doc_b still edits, renders, and saves cleanly!
    lok_bridge
        .post_key(
            &state,
            &sink,
            LokPostKeyRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'B'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    let tile_b2 = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile_b2.rgba_bytes, "sibling tab B after closing A");
    let save_b = lok_bridge
        .save_document(
            &state,
            &editor_io,
            EditorSaveDocumentRequest {
                document_session_id: doc_b,
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(save_b.nonce_refreshed);
    assert!(!save_b.closed_after_save);

    // Per-tab watermark tamper isolation: open doc_c (.pptx), trip watermark fail-closed on doc_c ONLY.
    let open_c = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(pptx_res.clone()),
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_c = open_c.document.document_session_id;
    let obs_c = editor_io.channel_purge_observer(doc_c).unwrap();
    assert_eq!(lok_bridge.session_count(), 2);

    report_watermark_fail_closed_inner(
        &state,
        &state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_c,
            reason: "mutation_observer_removed_overlay".to_owned(),
        },
    )
    .unwrap();
    assert!(!lok_bridge.is_document_active(doc_c));
    assert!(obs_c.is_fully_purged());
    assert!(
        lok_bridge.is_document_active(doc_b),
        "per-tab watermark tamper on doc_c MUST NOT kill healthy sibling doc_b"
    );
    assert!(!obs_b.is_fully_purged());
    let _ = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();

    // Global purge teardown #1: purge_all_sessions() scrubs ALL concurrent tabs & vault!
    let open_d = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &sink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res.clone()),
                device_id: None,
                passphrase: None,
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_d = open_d.document.document_session_id;
    let obs_d = editor_io.channel_purge_observer(doc_d).unwrap();
    assert_eq!(lok_bridge.session_count(), 2);
    let _ = drain_events(&mut event_rx);

    let purge_summary = state.purge_all_sessions();
    assert_eq!(
        purge_summary.purged_document_sessions, 3,
        "purge_all_sessions must purge doc_b, doc_d, and the tamper-locked doc_c session"
    );
    assert_eq!(lok_bridge.session_count(), 0);
    assert!(lok_bridge.active_document_session_id().is_none());
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(state.open_document_session_count(), 0);
    assert!(obs_b.is_fully_purged());
    assert!(obs_d.is_fully_purged());
    assert!(!state.session_state().vault_unlocked);
    assert_eq!(drain_events(&mut event_rx).len(), 0);

    // Global purge teardown #2: display_protection_loss & logout across concurrent tabs.
    let session_id_2 = h
        .login_desktop(
            &state,
            "alice-multitab@veil.test",
            "AliceMultiTab!99",
            &alice_totp,
        )
        .await;
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("multitab-ks-99"),
            device_id: None,
        })
        .await
        .unwrap();
    for res_id in [&docx_res, &xlsx_res] {
        let _ = lok_bridge
            .open_document(
                &state,
                &editor_io,
                &sink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id.clone()),
                    resource_id: Some(res_id.clone()),
                    device_id: None,
                    passphrase: None,
                    expected_session_id: Some(session_id_2),
                    close_previous_sessions: false,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
    }
    assert_eq!(lok_bridge.session_count(), 2);
    let dp_purge = state.purge_documents_for_display_protection_loss();
    assert_eq!(dp_purge.purged_document_sessions, 2);
    assert_eq!(lok_bridge.session_count(), 0);
    assert_eq!(editor_io.active_channel_count(), 0);
    assert!(!state.session_state().vault_unlocked);

    // Re-unlock the vault (purged by display-protection loss), re-open 2 tabs,
    // and verify logout() purges all concurrent workers & sessions.
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("multitab-ks-99"),
            device_id: None,
        })
        .await
        .unwrap();
    for res_id in [&docx_res, &pptx_res] {
        let _ = lok_bridge
            .open_document(
                &state,
                &editor_io,
                &sink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id.clone()),
                    resource_id: Some(res_id.clone()),
                    device_id: None,
                    passphrase: None,
                    expected_session_id: Some(session_id_2),
                    close_previous_sessions: false,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
    }
    assert_eq!(lok_bridge.session_count(), 2);
    let _ = state.logout().await.unwrap();
    assert_eq!(lok_bridge.session_count(), 0);
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(state.open_document_session_count(), 0);
}

#[tokio::test]
async fn lok_multi_tab_concurrent_in_flight_sibling_close_does_not_abort_active_tab() {
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-inflight");
    fs::create_dir_all(&alice_cfg).unwrap();

    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-inflight@veil.test",
            "AliceInFlight!99",
            "dev-inflight-1",
            "inflight-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "InFlightWS")
        .await;
    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "inflight-ks-99",
            &alice_totp,
            "a.docx",
            "office/a.docx",
            &build_real_docx_fixture("In-flight tab A"),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "inflight-ks-99",
            &alice_totp,
            "b.xlsx",
            "office/b.xlsx",
            &build_real_xlsx_fixture("In-flight tab B"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-inflight@veil.test",
            "AliceInFlight!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let doc_a = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("inflight-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap()
        .document
        .document_session_id;
    let doc_b = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(xlsx_res),
                device_id: None,
                passphrase: Some(SecretText::new("inflight-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap()
        .document
        .document_session_id;

    // Run tile renders on doc_a concurrently with closing sibling doc_b!
    let render_fut = async {
        for _ in 0..4 {
            let tile = lok_bridge
                .render_tile(
                    &state,
                    LokRenderTileRequest {
                        document_session_id: doc_a,
                        expected_session_id: Some(session_id),
                        part: 0,
                        canvas_width_px: 128,
                        canvas_height_px: 128,
                        tile_pos_x_twips: 0,
                        tile_pos_y_twips: 0,
                        tile_width_twips: 1920,
                        tile_height_twips: 1920,
                    },
                )
                .await?;
            assert_non_uniform_rgba(
                &tile.rgba_bytes,
                "concurrent render_tile during sibling close",
            );
        }
        Ok::<(), DesktopError>(())
    };

    let close_fut = async {
        tokio::task::yield_now().await;
        lok_bridge.close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: doc_b,
                close_document_session: true,
            },
        )
    };

    let (render_res, close_res) = tokio::join!(render_fut, close_fut);
    render_res.expect("closing sibling doc_b MUST NOT abort in-flight render_tile on doc_a");
    let closed_b = close_res.expect("sibling doc_b close must succeed");
    assert!(closed_b.editor_session_closed);
    assert!(!lok_bridge.is_document_active(doc_b));
    assert!(lok_bridge.is_document_active(doc_a));
    assert_eq!(lok_bridge.session_count(), 1);
}

#[tokio::test]
async fn lok_multi_tab_sandboxed_binary_isolated_pid_reap_and_global_purge() {
    let Ok(worker_bin) = discover_worker_binary(None, None) else {
        let require_real = std::env::var(REQUIRE_REAL_ENV)
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        assert!(
            !require_real,
            "{REQUIRE_REAL_ENV}=1 is set, but `veil-lok-worker` binary was not built/found"
        );
        return;
    };

    let _scratch_lock = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;
    let primary_before = snapshot_ephemeral_lok_entries(primary_ephemeral_scratch_dir());
    let temp_before = snapshot_ephemeral_lok_entries(&std::env::temp_dir());

    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-dual-pid");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (alice_id, alice_totp) = h
        .provision_user(
            &alice_cfg,
            "alice-dual-pid@veil.test",
            "AliceDualPid!99",
            "dev-dual-pid-1",
            "dual-pid-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice_id, &alice_cfg, &alice_totp, "DualPidWS")
        .await;
    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "dual-pid-ks-99",
            &alice_totp,
            "dual_a.docx",
            "office/dual_a.docx",
            &build_real_docx_fixture("Dual PID doc A"),
        )
        .await;
    let (xlsx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "dual-pid-ks-99",
            &alice_totp,
            "dual_b.xlsx",
            "office/dual_b.xlsx",
            &build_real_xlsx_fixture("Dual PID doc B"),
        )
        .await;

    let state = h.desktop_state(&alice_cfg);
    let session_id = h
        .login_desktop(
            &state,
            "alice-dual-pid@veil.test",
            "AliceDualPid!99",
            &alice_totp,
        )
        .await;
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(
        LokBridgeConfig {
            worker_bin_override: Some(worker_bin),
            launch_mode: LokWorkerLaunchMode::MockSandboxedBinary,
            ..LokBridgeConfig::default()
        },
        state.sandbox_posture_manager(),
    ));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let doc_a = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_res),
                device_id: None,
                passphrase: Some(SecretText::new("dual-pid-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap()
        .document
        .document_session_id;
    let doc_b = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id),
                resource_id: Some(xlsx_res),
                device_id: None,
                passphrase: Some(SecretText::new("dual-pid-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap()
        .document
        .document_session_id;

    let pid_a = lok_bridge
        .worker_pid_for_document(doc_a)
        .expect("doc_a worker PID");
    let pid_b = lok_bridge
        .worker_pid_for_document(doc_b)
        .expect("doc_b worker PID");
    assert_ne!(
        pid_a, pid_b,
        "concurrent LOK tabs MUST run in isolated OS worker processes"
    );
    assert!(lok_bridge.worker_sandbox_tier_for_document(doc_a).is_some());
    assert!(lok_bridge.worker_sandbox_tier_for_document(doc_b).is_some());

    // Close ONLY doc_a: pid_a must be reaped while pid_b stays alive and renders tiles!
    let closed_a = lok_bridge
        .close_document(
            &state,
            &editor_io,
            EditorIoCloseRequest {
                document_session_id: doc_a,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed_a.editor_session_closed);
    assert!(lok_bridge.worker_pid_for_document(doc_a).is_none());
    assert_eq!(lok_bridge.worker_pid_for_document(doc_b), Some(pid_b));
    #[cfg(target_os = "linux")]
    assert_linux_pid_reaped(pid_a);

    let tile_b = lok_bridge
        .render_tile(
            &state,
            LokRenderTileRequest {
                document_session_id: doc_b,
                expected_session_id: Some(session_id),
                part: 0,
                canvas_width_px: 128,
                canvas_height_px: 128,
                tile_pos_x_twips: 0,
                tile_pos_y_twips: 0,
                tile_width_twips: 1920,
                tile_height_twips: 1920,
            },
        )
        .await
        .unwrap();
    assert_non_uniform_rgba(&tile_b.rgba_bytes, "doc_b worker alive after doc_a reaped");

    // Global purge_all_sessions() reaps doc_b and leaves zero leaked scratch directories!
    let purge = state.purge_all_sessions();
    assert_eq!(purge.purged_document_sessions, 1);
    assert_eq!(lok_bridge.session_count(), 0);
    assert!(lok_bridge.worker_pid_for_document(doc_b).is_none());
    #[cfg(target_os = "linux")]
    assert_linux_pid_reaped(pid_b);

    drop(lok_bridge);
    let primary_after = snapshot_ephemeral_lok_entries(primary_ephemeral_scratch_dir());
    let temp_after = snapshot_ephemeral_lok_entries(&std::env::temp_dir());
    assert_eq!(
        primary_before, primary_after,
        "zero ephemeral scratch dirs may leak in primary scratch dir after multi-tab purge"
    );
    assert_eq!(
        temp_before, temp_after,
        "zero ephemeral scratch dirs may leak in temp_dir after multi-tab purge"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn lock_session_during_in_flight_lok_open_immediately_kills_and_reaps_pending_worker() {
    use std::os::unix::fs::PermissionsExt as _;

    let _scratch_guard = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-pending-reap-cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (user_id, totp_secret) = h
        .provision_user(
            &alice_cfg,
            "pending_reap@veil.test",
            "PendingReapPass!99",
            "dev-pending-reap",
            "pending-reap-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &user_id, &alice_cfg, &totp_secret, "PendingWS")
        .await;

    let (docx_res, _) = h
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            "pending-reap-ks-99",
            &totp_secret,
            "slow.docx",
            "pending/slow.docx",
            &build_real_docx_fixture("VEIL_PENDING_REAP_CANARY_1616"),
        )
        .await;

    let state = Arc::new(h.desktop_state(&alice_cfg));
    let session_id = h
        .login_desktop(
            &state,
            "pending_reap@veil.test",
            "PendingReapPass!99",
            &totp_secret,
        )
        .await;

    let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
    let ospipe_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        },
        SandboxHostPosture {
            platform: SandboxPlatform::current(),
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "test".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "forced OsPipeOnly for lock-during-open reap test".to_owned(),
            },
            details: "OsPipeOnly lock-during-open reap test".to_owned(),
        },
        Some(fallback),
    ));

    let fake_prog = h.work_dir.path().join("fake-lo-program-pending-reap");
    fs::create_dir_all(&fake_prog).unwrap();
    let (_, merged_name) = veil_lok_worker::platform_lok_library_names();
    fs::write(fake_prog.join(merged_name), vec![0x7Fu8; 256]).unwrap();

    let pid_file = h.work_dir.path().join("slow-pending-worker.pid");
    let slow_worker = h.work_dir.path().join("slow-pending-lok-worker");
    let script = format!(
        "#!/bin/sh\nprintf '%s' \"$$\" > \"{}\"\nif [ -n \"$VEIL_LOK_SCRATCH_DIR\" ]; then\n  printf 'CANARY_PENDING_REAP' > \"$VEIL_LOK_SCRATCH_DIR/canary.docx\"\nfi\nexec sleep 15\n",
        pid_file.display()
    );
    fs::write(&slow_worker, script).unwrap();
    fs::set_permissions(&slow_worker, fs::Permissions::from_mode(0o755)).unwrap();

    let lok_cfg = LokBridgeConfig {
        worker_bin_override: Some(slow_worker),
        program_dir_override: Some(fake_prog),
        launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
        io_timeout: std::time::Duration::from_secs(15),
        ..LokBridgeConfig::default()
    };

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(lok_cfg, ospipe_posture));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let primary_before = snapshot_ephemeral_lok_entries(primary_ephemeral_scratch_dir());
    let temp_before = snapshot_ephemeral_lok_entries(&std::env::temp_dir());

    let bridge_bg = Arc::clone(&lok_bridge);
    let state_bg = Arc::clone(&state);
    let editor_bg = Arc::clone(&editor_io);
    let open_task = tokio::spawn(async move {
        bridge_bg
            .open_document(
                &state_bg,
                &editor_bg,
                &NoopLokEventSink,
                LokOpenDocumentRequest {
                    document_session_id: None,
                    workspace_id: Some(ws_id),
                    resource_id: Some(docx_res),
                    device_id: None,
                    passphrase: Some(SecretText::new("pending-reap-ks-99")),
                    expected_session_id: Some(session_id),
                    close_previous_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
    });

    // Wait until the pending open is registered AND the slow worker process has written its PID.
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < wait_deadline {
        if lok_bridge.pending_open_count() == 1
            && pid_file.exists()
            && fs::read_to_string(&pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .is_some()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        lok_bridge.pending_open_count(),
        1,
        "in-flight open must register as a purgeable PendingLokOpen"
    );
    let spawned_pid: u32 = fs::read_to_string(&pid_file)
        .expect("read worker pid file")
        .trim()
        .parse()
        .expect("parse worker pid");
    assert!(spawned_pid > 0, "worker must report a valid positive PID");

    // Lock the desktop session mid-open -> MUST immediately cancel, kill, and reap the worker!
    let lock_started = std::time::Instant::now();
    let _ = state.lock_session();

    let open_res = tokio::time::timeout(std::time::Duration::from_secs(4), open_task)
        .await
        .expect("lock_session MUST abort in-flight open_document well before 15s worker timeout")
        .expect("open_task join");
    let elapsed = lock_started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "lock_session abort took too long: {elapsed:?}"
    );
    assert!(
        matches!(open_res, Err(DesktopError::SessionLocked(_))),
        "expected SessionLocked when locked mid-open, got {open_res:?}"
    );
    assert_eq!(lok_bridge.session_count(), 0);
    assert_eq!(lok_bridge.pending_open_count(), 0);
    #[cfg(target_os = "linux")]
    assert_linux_pid_reaped(spawned_pid);

    drop(lok_bridge);
    let primary_after = snapshot_ephemeral_lok_entries(primary_ephemeral_scratch_dir());
    let temp_after = snapshot_ephemeral_lok_entries(&std::env::temp_dir());
    assert_eq!(
        primary_before, primary_after,
        "zero ephemeral scratch dirs may leak after lock-during-open reap"
    );
    assert_eq!(
        temp_before, temp_after,
        "zero ephemeral scratch dirs may leak in temp_dir after lock-during-open reap"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_pending_lok_opens_cap_rejects_excess_and_cancels_single_doc_cleanly() {
    use std::os::unix::fs::PermissionsExt as _;

    let _scratch_guard = EPHEMERAL_SCRATCH_TEST_LOCK.lock().await;
    let h = LokIntegrationHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice_cfg = h.work_dir.path().join("alice-pending-cap-cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    let (user_id, totp_secret) = h
        .provision_user(
            &alice_cfg,
            "pending_cap@veil.test",
            "PendingCapPass!99",
            "dev-pending-cap",
            "pending-cap-ks-99",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &user_id, &alice_cfg, &totp_secret, "PendCapWS")
        .await;

    let mut doc_ids = Vec::new();
    for idx in 1..=5usize {
        let (doc_id, _) = h
            .upload_encrypted_document(
                &alice_cfg,
                &ws_id,
                "pending-cap-ks-99",
                &totp_secret,
                &format!("doc_{idx}.docx"),
                &format!("pendingcap/doc_{idx}.docx"),
                &build_real_docx_fixture(&format!("VEIL_PENDCAP_{idx}")),
            )
            .await;
        doc_ids.push(doc_id);
    }

    let state = Arc::new(h.desktop_state(&alice_cfg));
    let session_id = h
        .login_desktop(
            &state,
            "pending_cap@veil.test",
            "PendingCapPass!99",
            &totp_secret,
        )
        .await;

    let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
    let ospipe_posture = Arc::new(SandboxPostureManager::with_posture_and_executor(
        SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        },
        SandboxHostPosture {
            platform: SandboxPlatform::current(),
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "test".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "forced OsPipeOnly for pending open cap test".to_owned(),
            },
            details: "OsPipeOnly pending open cap test".to_owned(),
        },
        Some(fallback),
    ));

    let fake_prog = h.work_dir.path().join("fake-lo-program-pending-cap");
    fs::create_dir_all(&fake_prog).unwrap();
    let (_, merged_name) = veil_lok_worker::platform_lok_library_names();
    fs::write(fake_prog.join(merged_name), vec![0x7Fu8; 256]).unwrap();

    let slow_worker = h.work_dir.path().join("slow-pending-cap-worker");
    fs::write(&slow_worker, "#!/bin/sh\nexec sleep 15\n").unwrap();
    fs::set_permissions(&slow_worker, fs::Permissions::from_mode(0o755)).unwrap();

    let lok_cfg = LokBridgeConfig {
        worker_bin_override: Some(slow_worker),
        program_dir_override: Some(fake_prog),
        launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
        io_timeout: std::time::Duration::from_secs(15),
        ..LokBridgeConfig::default()
    };

    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::with_config(lok_cfg, ospipe_posture));
    let _lok_hook = lok_bridge.attach_to_desktop_state(&state, &editor_io);

    let spawn_open = |res_id: String| {
        let bridge_bg = Arc::clone(&lok_bridge);
        let state_bg = Arc::clone(&state);
        let editor_bg = Arc::clone(&editor_io);
        let ws = ws_id.clone();
        tokio::spawn(async move {
            bridge_bg
                .open_document(
                    &state_bg,
                    &editor_bg,
                    &NoopLokEventSink,
                    LokOpenDocumentRequest {
                        document_session_id: None,
                        workspace_id: Some(ws),
                        resource_id: Some(res_id),
                        device_id: None,
                        passphrase: Some(SecretText::new("pending-cap-ks-99")),
                        expected_session_id: Some(session_id),
                        close_previous_sessions: false,
                        read_only: false,
                        skip_edit_lease: false,
                    },
                )
                .await
        })
    };

    let mut tasks = Vec::new();
    for doc_id in doc_ids.iter().take(4).cloned() {
        tasks.push(spawn_open(doc_id));
    }

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while lok_bridge.pending_open_count() < 4 && std::time::Instant::now() < wait_deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(lok_bridge.pending_open_count(), 4);

    // 5th concurrent open MUST be rejected fail-closed immediately by MAX_PENDING_LOK_OPENS (4).
    let fifth_started = std::time::Instant::now();
    let fifth_err = lok_bridge
        .open_document(
            &state,
            &editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(doc_ids[4].clone()),
                device_id: None,
                passphrase: Some(SecretText::new("pending-cap-ks-99")),
                expected_session_id: Some(session_id),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .expect_err("5th concurrent LOK open must be rejected by pending startup cap");
    assert!(
        matches!(fifth_err, DesktopError::InvalidInput(_)),
        "expected InvalidInput on pending cap overflow, got {fifth_err:?}"
    );
    assert!(fifth_started.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(lok_bridge.pending_open_count(), 4);

    // Lock session cleans up all 4 pending workers cleanly and promptly.
    let _ = state.lock_session();
    for task in tasks {
        let res = tokio::time::timeout(std::time::Duration::from_secs(4), task)
            .await
            .expect("pending task aborted promptly")
            .expect("pending task join");
        assert!(matches!(res, Err(DesktopError::SessionLocked(_))));
    }
    assert_eq!(lok_bridge.pending_open_count(), 0);
    assert_eq!(lok_bridge.session_count(), 0);
}
