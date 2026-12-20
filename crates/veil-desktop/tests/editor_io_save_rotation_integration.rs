//! Comprehensive end-to-end integration tests for:
//! - Story #37: In-Memory Open I/O Interception & Persistence Hardening
//! - Story #38: Atomic Save/Close Stream Interception with Fresh CSPRNG Nonces,
//!   Crash-Safe Key Rotation + Rollback, Optimistic Concurrency, and Memory Zeroization
//!
//! Scenarios verified end-to-end against live `veil-server` + `StorageBackend` +
//! `DesktopAppState` + `EditorRuntimeManager` + `EditorIoService`:
//! 1. In-memory open + edit + save + close with directory snapshots/monitoring across
//!    temp, home, app data, and blind storage directories proving ZERO plaintext files
//!    or fragments appear on disk at any stage (plus real anonymous stdio pipe transfer).
//! 2. Explicit persistence hardening (`disable_autosave`, `disable_backups`,
//!    `disable_lockfiles`, `disable_crash_recovery_dumps`, `disable_recent_files`)
//!    enforced on local & mock backends and unhardened configs rejected fail-closed.
//! 3. Atomic save with fresh CSPRNG nonces (asserting raw ciphertext bytes, metadata
//!    AEAD nonces, and payload stream AEAD nonces strictly differ across consecutive
//!    saves of both identical and modified content) + round-trip re-open verification.
//! 4. Crash-safe key rotation (`POST /v1/keys/rotate` advances `key_version`, commits
//!    new opaque blob, supersedes old blob, updates encrypted `WorkspaceManifest`,
//!    supports policy-triggered rotation, and re-opens cleanly) PLUS rollback test
//!    proving uncommitted new blob is deleted on injected server rotation failure while
//!    preserving original blob & key.
//! 5. Optimistic concurrency conflict (`WriteCondition::IfMatch` failure on out-of-band
//!    remote blob change surfaces `storage_conflict` cleanly without clobbering remote
//!    ciphertext or writing plaintext to disk).
//! 6. `ViewOnly` / `.pdf` save rejection + `expected_session_id` lock/switch race
//!    rejection + immediate deterministic zeroization of plaintext buffers, pipes, and
//!    keys on close, document switch, workspace switch, lock, and logout.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State as AxumState};
use axum::http::StatusCode as AxumStatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
#[cfg(unix)]
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io_and_clock,
};
use veil_crypto::{
    HEADER_LEN, KdfParams, METADATA_MAGIC, NONCE_LEN, SEALED_BLOB_MAGIC, StreamHeader,
};
#[cfg(unix)]
use veil_desktop::stream_through_anonymous_stdio_pipe_with_executor;
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DocxDocument, EditableDocumentContent,
    EditorApplyEditRequest, EditorEditOperation, EditorIoCloseRequest, EditorIoOpenRequest,
    EditorIoService, EditorPersistenceHardening, EditorRuntimeBackend, EditorRuntimeConfig,
    EditorRuntimeManager, EditorSaveDocumentRequest, EditorSavePolicy,
    GetDocumentWatermarkSpecRequest, ListWorkspaceEntriesRequest, LocalHeadlessEditorBackend,
    LoginRequest, MemoryTransportKind, OpenDocumentSessionRequest,
    ReportWatermarkFailClosedRequest, SimulatedEditorBackend, VerifyTotpRequest,
    report_watermark_fail_closed_inner, serialize_document_content,
    stream_through_anonymous_stdio_pipe,
};
#[cfg(unix)]
use veil_sandbox::OsPipeSandboxExecutor;
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
    NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
    WorkspaceId as StorageWorkspaceId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "veil-editor-io-it-bootstrap-secret-2026";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct EditorIoHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl EditorIoHarness {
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
            "editor-io-it".to_owned(),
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
        let email = "admin-io@veil.test";
        let password = "AdminIoPassword!99";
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
    ) -> (String, String) {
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
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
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

/// Recursively snapshots every file under `root` (relative path -> byte length).
fn snapshot_directory_tree(root: &Path) -> BTreeMap<PathBuf, u64> {
    let mut out = BTreeMap::new();
    collect_tree(root, root, &mut out);
    out
}

fn collect_tree(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, u64>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
        if path.is_dir() {
            collect_tree(base, &path, out);
        } else if let Ok(meta) = fs::metadata(&path) {
            out.insert(rel, meta.len());
        }
    }
}

/// Scans every file under `roots` to prove zero occurrences of any plaintext sentinel substring.
fn assert_zero_plaintext_fragments_on_disk(roots: &[&Path], sentinels: &[&[u8]]) {
    for root in roots {
        scan_dir_for_sentinels(root, sentinels);
    }
}

fn scan_dir_for_sentinels(dir: &Path, sentinels: &[&[u8]]) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let ext_is_forbidden = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("bak") || e.eq_ignore_ascii_case("tmp"));
            assert!(
                !name.starts_with(".~lock.") && !ext_is_forbidden,
                "forbidden editor lock/backup/temp file detected on disk: {}",
                path.display()
            );
        }
        if path.is_dir() {
            scan_dir_for_sentinels(&path, sentinels);
        } else if let Ok(bytes) = fs::read(&path) {
            for needle in sentinels {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == *needle),
                    "plaintext sentinel `{}` leaked into disk file `{}`",
                    String::from_utf8_lossy(needle),
                    path.display()
                );
            }
        }
    }
}

/// Extracts BOTH the 12-byte metadata AEAD nonce AND the 12-byte payload stream AEAD nonce
/// directly from a raw `VBLB`-framed encrypted Veil blob.
fn extract_vblb_nonces(raw_blob: &[u8]) -> ([u8; NONCE_LEN], [u8; NONCE_LEN]) {
    assert!(raw_blob.len() > 10 + HEADER_LEN);
    assert_eq!(&raw_blob[0..4], &SEALED_BLOB_MAGIC);
    let meta_wire_len = usize::try_from(u32::from_be_bytes([
        raw_blob[6],
        raw_blob[7],
        raw_blob[8],
        raw_blob[9],
    ]))
    .unwrap();
    let meta_wire = &raw_blob[10..10 + meta_wire_len];
    assert_eq!(&meta_wire[0..4], &METADATA_MAGIC);
    let meta_ct = &meta_wire[10..];
    let meta_header = StreamHeader::from_bytes(&meta_ct[..HEADER_LEN]).unwrap();

    let body_stream = &raw_blob[10 + meta_wire_len..];
    let body_header = StreamHeader::from_bytes(&body_stream[..HEADER_LEN]).unwrap();

    (meta_header.base_nonce, body_header.base_nonce)
}

// ---------------------------------------------------------------------------
// Scenario 1: Zero Plaintext Files on Disk Across Open + Edit + Save + Close
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_1_in_memory_open_edit_save_close_writes_zero_plaintext_to_disk() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s1");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceScenario1Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s1@veil.test",
            "AlicePass!99",
            "dev_alice_s1",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Zero_Disk_Workspace",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let run_nonce = Uuid::new_v4().simple().to_string();
    let initial_sentinel_str = format!("SENTINEL_INITIAL_SECRET_ALPHA_{run_nonce}");
    let edited_sentinel_str = format!("SENTINEL_MODIFIED_SECRET_BETA_{run_nonce}");
    let initial_sentinel = initial_sentinel_str.as_bytes();
    let edited_sentinel = edited_sentinel_str.as_bytes();
    let unique_doc_name = format!("Confidential_Report_{run_nonce}.txt");
    let unique_vpath = format!("/Board/{unique_doc_name}");
    let (res_id, _blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            &unique_doc_name,
            &unique_vpath,
            initial_sentinel,
        )
        .await;

    // Genuine disk monitoring targets: real `std::env::temp_dir()`, `alice_cfg`, and `harness.sync_root`.
    let real_sys_temp = std::env::temp_dir();
    let sys_temp_before = snapshot_top_level_entries(&real_sys_temp);
    let alice_cfg_before = snapshot_directory_tree(&alice_cfg);

    let all_scan_dirs = [harness.sync_root.path(), alice_cfg.as_path()];
    let sentinels: [&[u8]; 4] = [
        initial_sentinel,
        edited_sentinel,
        unique_doc_name.as_bytes(),
        b"Zero_Disk_Workspace",
    ];
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);

    let state = harness.desktop_state(&alice_cfg);
    let session_id = harness
        .login_desktop(&state, "alice-s1@veil.test", "AlicePass!99", &alice_totp)
        .await;

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    // 1a. Open via authenticated in-memory duplex pipe
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s1".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    assert_eq!(opened.transport_kind, MemoryTransportKind::OsMemoryPipe);
    assert_eq!(
        opened.persistence_hardening,
        EditorPersistenceHardening::hardened()
    );
    assert_eq!(
        opened.bytes_streamed,
        u64::try_from(initial_sentinel.len()).unwrap()
    );
    assert_eq!(
        opened.buffer.content,
        EditableDocumentContent::Txt {
            text: initial_sentinel_str.clone(),
        }
    );
    let metrics = editor_io
        .channel_metrics(opened.document.document_session_id)
        .unwrap();
    assert_eq!(metrics.bytes_streamed_in, opened.bytes_streamed);

    // Verify ZERO new/modified files in alice_cfg, ZERO plaintext fragments in sync_root/alice_cfg,
    // and ZERO plaintext/lockfile artifacts among any new entries in real `std::env::temp_dir()`.
    assert_eq!(snapshot_directory_tree(&alice_cfg), alice_cfg_before);
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
    assert_no_new_temp_dir_leaks(
        &real_sys_temp,
        &sys_temp_before,
        &sentinels[..3],
        &unique_doc_name,
    );

    // 1b. Apply in-memory edit
    let edited = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: edited_sentinel_str.clone(),
                },
            },
        )
        .unwrap();
    assert!(edited.dirty);
    assert_eq!(snapshot_directory_tree(&alice_cfg), alice_cfg_before);
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
    assert_no_new_temp_dir_leaks(
        &real_sys_temp,
        &sys_temp_before,
        &sentinels[..3],
        &unique_doc_name,
    );

    // 1c. Atomic Save strictly via memory pipe
    let saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s1".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(saved.nonce_refreshed);
    assert_eq!(saved.document_version, 2);
    assert_eq!(snapshot_directory_tree(&alice_cfg), alice_cfg_before);
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
    assert_no_new_temp_dir_leaks(
        &real_sys_temp,
        &sys_temp_before,
        &sentinels[..3],
        &unique_doc_name,
    );

    // 1d. Close & verify complete purge
    let observer = editor_io
        .channel_purge_observer(opened.document.document_session_id)
        .unwrap();
    let closed = editor_io
        .close_document(
            &state,
            &editor,
            EditorIoCloseRequest {
                document_session_id: opened.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();
    assert!(closed.editor_session_closed);
    assert!(closed.io_channel_closed);
    assert!(closed.document_session_closed);
    assert!(observer.is_fully_purged());
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(editor.active_session_count(), 0);
    assert_eq!(state.open_document_session_count(), 0);
    assert_eq!(snapshot_directory_tree(&alice_cfg), alice_cfg_before);
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
    assert_no_new_temp_dir_leaks(
        &real_sys_temp,
        &sys_temp_before,
        &sentinels[..3],
        &unique_doc_name,
    );

    // 1e. Verify real OS anonymous stdio pipe (`Stdio::piped()`) under BOTH:
    //   (i) native `SandboxPostureManager::from_env()` (Linux namespaces/seccomp, macOS Seatbelt)
    //       using a single self-contained executable (`/bin/cat`, no child `exec` or `fork`), and
    //   (ii) `OsPipeSandboxExecutor` with `/bin/sh -c` to verify `env_clear()`, persistence
    //        hardening env vars, and zero writes in explicit monitored temp/home/appdata dirs.
    #[cfg(unix)]
    {
        let cat_path = if Path::new("/bin/cat").exists() {
            PathBuf::from("/bin/cat")
        } else {
            PathBuf::from("/usr/bin/cat")
        };
        if cat_path.exists() {
            let sandboxed_pipe_out = stream_through_anonymous_stdio_pipe(
                &cat_path,
                &[],
                &EditorPersistenceHardening::hardened(),
                edited_sentinel,
                4096,
            )
            .await
            .unwrap();
            assert_eq!(sandboxed_pipe_out.as_slice(), edited_sentinel);
            assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
            assert_no_new_temp_dir_leaks(
                &real_sys_temp,
                &sys_temp_before,
                &sentinels[..3],
                &unique_doc_name,
            );
        }

        let sh_path = if Path::new("/bin/sh").exists() {
            PathBuf::from("/bin/sh")
        } else {
            PathBuf::from("/usr/bin/sh")
        };
        if sh_path.exists() {
            let monitored_temp = tempfile::tempdir().unwrap();
            let monitored_home = tempfile::tempdir().unwrap();
            let monitored_appdata = tempfile::tempdir().unwrap();
            let probe_script = "test -z \"$TMPDIR\" && test -z \"$HOME\" && test -z \"$XDG_CONFIG_HOME\" && test -z \"$XDG_CACHE_HOME\" && test \"$VEIL_EDITOR_DISK_PERSISTENCE\" = \"0\" && test \"$SAL_DISABLE_RECOVERY\" = \"1\" && test \"$SAL_ENABLE_FILE_LOCKING\" = \"0\" && exec cat";
            let pipe_out = stream_through_anonymous_stdio_pipe_with_executor(
                &sh_path,
                &[
                    "-c".to_owned(),
                    probe_script.to_owned(),
                    "veil-probe".to_owned(),
                    monitored_temp.path().display().to_string(),
                    monitored_home.path().display().to_string(),
                    monitored_appdata.path().display().to_string(),
                ],
                &EditorPersistenceHardening::hardened(),
                edited_sentinel,
                4096,
                Duration::from_secs(15),
                Arc::new(OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_secs(15))),
            )
            .await
            .unwrap();
            assert_eq!(pipe_out.as_slice(), edited_sentinel);
            assert!(snapshot_directory_tree(monitored_temp.path()).is_empty());
            assert!(snapshot_directory_tree(monitored_home.path()).is_empty());
            assert!(snapshot_directory_tree(monitored_appdata.path()).is_empty());
            assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
            assert_no_new_temp_dir_leaks(
                &real_sys_temp,
                &sys_temp_before,
                &sentinels[..3],
                &unique_doc_name,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Scenario 2: Persistence Hardening Enforced & Unhardened Configs Rejected
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_2_persistence_hardening_enforced_on_local_and_mock_backends() {
    let invalid_configs = [
        (
            "autosave",
            EditorPersistenceHardening {
                disable_autosave: false,
                ..EditorPersistenceHardening::hardened()
            },
        ),
        (
            "backups",
            EditorPersistenceHardening {
                disable_backups: false,
                ..EditorPersistenceHardening::hardened()
            },
        ),
        (
            "lockfiles",
            EditorPersistenceHardening {
                disable_lockfiles: false,
                ..EditorPersistenceHardening::hardened()
            },
        ),
        (
            "crash_recovery",
            EditorPersistenceHardening {
                disable_crash_recovery_dumps: false,
                ..EditorPersistenceHardening::hardened()
            },
        ),
        (
            "recent_files",
            EditorPersistenceHardening {
                disable_recent_files: false,
                ..EditorPersistenceHardening::hardened()
            },
        ),
    ];

    let profile_uri = "file:///dev/shm/veil-lo-profile-test";

    for (label, bad_hardening) in invalid_configs {
        assert!(
            matches!(
                bad_hardening.validate(),
                Err(DesktopError::SecurityPolicyViolation(_))
            ),
            "unhardened `{label}` must fail validation"
        );

        let bad_cfg = EditorRuntimeConfig {
            persistence_hardening: bad_hardening.clone(),
            ..EditorRuntimeConfig::default()
        };
        assert!(matches!(
            bad_cfg.validate(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let local_backend = LocalHeadlessEditorBackend::embedded_only();
        assert!(matches!(
            local_backend.start(&bad_cfg),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let mock_backend = SimulatedEditorBackend::new();
        assert!(matches!(
            mock_backend.start(&bad_cfg),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        assert!(matches!(
            EditorRuntimeManager::new(bad_cfg, Arc::new(SimulatedEditorBackend::new())),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        assert!(matches!(
            LocalHeadlessEditorBackend::build_libreoffice_hardening_args(
                profile_uri,
                &bad_hardening,
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        assert!(matches!(
            stream_through_anonymous_stdio_pipe(
                Path::new("/bin/cat"),
                &[],
                &bad_hardening,
                b"payload",
                1024,
            )
            .await,
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    // Hardened config succeeds on both LocalHeadlessEditorBackend and SimulatedEditorBackend.
    let hardened = EditorPersistenceHardening::hardened();
    hardened.validate().unwrap();
    let env_map: BTreeMap<&str, &str> = hardened.env_vars().into_iter().collect();
    assert_eq!(env_map.get("VEIL_EDITOR_DISK_PERSISTENCE"), Some(&"0"));
    assert_eq!(env_map.get("VEIL_EDITOR_AUTOSAVE_DISABLED"), Some(&"1"));
    assert_eq!(env_map.get("VEIL_EDITOR_BACKUPS_DISABLED"), Some(&"1"));
    assert_eq!(env_map.get("VEIL_EDITOR_LOCKFILES_DISABLED"), Some(&"1"));
    assert_eq!(
        env_map.get("VEIL_EDITOR_CRASH_RECOVERY_DISABLED"),
        Some(&"1")
    );
    assert_eq!(env_map.get("VEIL_EDITOR_RECENT_FILES_DISABLED"), Some(&"1"));
    assert_eq!(env_map.get("SAL_DISABLE_RECOVERY"), Some(&"1"));
    assert_eq!(env_map.get("SAL_ENABLE_FILE_LOCKING"), Some(&"0"));

    let lo_args =
        LocalHeadlessEditorBackend::build_libreoffice_hardening_args(profile_uri, &hardened)
            .unwrap();
    assert!(lo_args.contains(&"--norestore".to_owned()));
    assert!(lo_args.contains(&"--nolockcheck".to_owned()));
    assert!(lo_args.contains(&"--nodefault".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_ENABLE_FILE_LOCKING=0".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_DISABLE_RECOVERY=1".to_owned()));
    assert!(lo_args.contains(&format!("-env:UserInstallation={profile_uri}")));
    assert!(
        !lo_args.iter().any(|arg| arg.contains("--accept=socket")),
        "unauthenticated loopback UNO TCP socket must never be passed"
    );

    let mock_backend = Arc::new(SimulatedEditorBackend::new());
    let mgr = EditorRuntimeManager::new(
        EditorRuntimeConfig::default(),
        Arc::clone(&mock_backend) as _,
    )
    .unwrap();
    let health = mgr.ensure_healthy().unwrap();
    assert!(health.disk_persistence_disabled);
    assert_eq!(health.persistence_hardening, hardened);
    assert_eq!(mock_backend.last_persistence_hardening(), Some(hardened));
}

// ---------------------------------------------------------------------------
// Scenario 3: Atomic Save with Fresh CSPRNG Nonces & Round-Trip Re-Open
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_3_atomic_save_generates_unique_csprng_nonces_and_roundtrips() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s3");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceScenario3Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s3@veil.test",
            "AlicePass!99",
            "dev_alice_s3",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Nonce_Rotation_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    // Upload a valid .docx document to verify OOXML + nonce uniqueness end-to-end
    let initial_docx = serialize_document_content(&EditableDocumentContent::Docx(DocxDocument {
        paragraphs: vec!["Original paragraph one.".to_owned()],
    }))
    .unwrap();
    let (res_id, blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Quarterly_Plan.docx",
            "/Docs/Quarterly_Plan.docx",
            &initial_docx,
        )
        .await;

    let state = harness.desktop_state(&alice_cfg);
    let session_id = harness
        .login_desktop(&state, "alice-s3@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let backend = harness.nextcloud_backend();
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    backend.mount_workspace(&storage_ws).await.unwrap();
    let blob_addr = BlobAddress::new(storage_ws.clone(), BlobId::new(&blob_id).unwrap());

    let (raw_initial, _) = backend
        .get_blob(&blob_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (meta_nonce_0, stream_nonce_0) = extract_vblb_nonces(&raw_initial);

    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s3".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    // Edit & Save #1
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::AppendDocxParagraph {
                    text: "Appended board recommendation.".to_owned(),
                },
            },
        )
        .unwrap();

    let save_1 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s3".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!save_1.rotated);
    assert!(save_1.nonce_refreshed);
    assert_eq!(save_1.document_version, 2);
    assert_ne!(
        save_1.opaque_blob_id, blob_id,
        "Story 4 Branch B save must commit a fresh immutable opaque blob ID"
    );

    let save_1_addr = BlobAddress::new(
        storage_ws.clone(),
        BlobId::new(&save_1.opaque_blob_id).unwrap(),
    );
    let (raw_save_1, _) = backend
        .get_blob(&save_1_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (meta_nonce_1, stream_nonce_1) = extract_vblb_nonces(&raw_save_1);
    assert_ne!(raw_save_1, raw_initial);
    assert_ne!(meta_nonce_1, meta_nonce_0);
    assert_ne!(stream_nonce_1, stream_nonce_0);

    // Save #2 with IDENTICAL content (proves CSPRNG nonces are NEVER reused)
    let save_2 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s3".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(save_2.document_version, 3);
    assert_eq!(save_2.plaintext_sha256, save_1.plaintext_sha256);
    assert_ne!(save_2.opaque_blob_id, save_1.opaque_blob_id);

    let save_2_addr = BlobAddress::new(
        storage_ws.clone(),
        BlobId::new(&save_2.opaque_blob_id).unwrap(),
    );
    let (raw_save_2, _) = backend
        .get_blob(&save_2_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (meta_nonce_2, stream_nonce_2) = extract_vblb_nonces(&raw_save_2);
    assert_ne!(
        raw_save_2, raw_save_1,
        "identical-content saves must produce distinct ciphertext"
    );
    assert_ne!(
        meta_nonce_2, meta_nonce_1,
        "metadata AEAD nonces must be unique per save"
    );
    assert_ne!(
        stream_nonce_2, stream_nonce_1,
        "stream AEAD nonces must be unique per save"
    );

    // Edit again & Save #3 with close_after_save = true
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::UpdateDocxParagraph {
                    index: 0,
                    text: "Updated executive summary.".to_owned(),
                },
            },
        )
        .unwrap();

    let save_3 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s3".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(save_3.document_version, 4);
    assert!(save_3.closed_after_save);
    assert_eq!(editor.active_session_count(), 0);
    assert_eq!(state.open_document_session_count(), 0);

    assert_ne!(save_3.opaque_blob_id, save_2.opaque_blob_id);
    let save_3_addr = BlobAddress::new(
        storage_ws.clone(),
        BlobId::new(&save_3.opaque_blob_id).unwrap(),
    );
    let (raw_save_3, _) = backend
        .get_blob(&save_3_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let (meta_nonce_3, stream_nonce_3) = extract_vblb_nonces(&raw_save_3);
    assert_ne!(raw_save_3, raw_save_2);
    assert_ne!(meta_nonce_3, meta_nonce_2);
    assert_ne!(stream_nonce_3, stream_nonce_2);

    // Round-trip re-open decryption verification
    let reopened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: res_id,
                device_id: Some("dev_alice_s3".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(reopened.document.document_version, 4);
    assert_eq!(
        reopened.buffer.content,
        EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec![
                "Updated executive summary.".to_owned(),
                "Appended board recommendation.".to_owned(),
            ],
        })
    );
}

// ---------------------------------------------------------------------------
// Scenario 4: Key Rotation Save + Manifest Update + Crash-Safe Rollback Proxy
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FaultProxyState {
    upstream_url: String,
    http: Client,
    fail_rotate: Arc<AtomicUsize>,
    rotate_attempts: Arc<AtomicUsize>,
}

async fn proxy_handler(AxumState(proxy): AxumState<FaultProxyState>, req: Request) -> Response {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str)
        .to_owned();
    let method = req.method().clone();

    if method == axum::http::Method::POST && path_and_query == "/v1/keys/rotate" {
        proxy.rotate_attempts.fetch_add(1, Ordering::SeqCst);
        let mode = proxy.fail_rotate.load(Ordering::SeqCst);
        if mode != 0 {
            let (status, code) = if mode == 1 {
                (AxumStatusCode::CONFLICT, "injected_definitive_rejection")
            } else {
                (
                    AxumStatusCode::INTERNAL_SERVER_ERROR,
                    "injected_rotation_failure",
                )
            };
            let body = serde_json::json!({
                "error": {
                    "code": code,
                    "message": "simulated server failure during key rotation commit"
                }
            })
            .to_string();
            return (status, [("content-type", "application/json")], body).into_response();
        }
    }

    let headers = req.headers().clone();
    let body_bytes = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();

    let target_url = format!("{}{path_and_query}", proxy.upstream_url);
    let mut builder = proxy.http.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
        &target_url,
    );
    for (k, v) in &headers {
        if k.as_str().eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_bytes());
    }
    let upstream_resp = builder.body(body_bytes).send().await.unwrap();
    let status = AxumStatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap();

    let mut out = Response::builder().status(status);
    for (k, v) in &resp_headers {
        if k.as_str().eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        out = out.header(k.as_str(), v.as_bytes());
    }
    out.body(Body::from(resp_bytes)).unwrap()
}

#[tokio::test]
async fn scenario_4_key_rotation_advances_key_version_updates_manifest_and_rolls_back_on_server_failure()
 {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    // Spin up live forwarding proxy to inject controlled POST /v1/keys/rotate failures
    // (0 = pass, 1 = definitive 409 rejection, 2 = ambiguous 500 server error).
    let fail_rotate = Arc::new(AtomicUsize::new(0));
    let rotate_attempts = Arc::new(AtomicUsize::new(0));
    let proxy_state = FaultProxyState {
        upstream_url: harness.server_url.clone(),
        http: Client::new(),
        fail_rotate: Arc::clone(&fail_rotate),
        rotate_attempts: Arc::clone(&rotate_attempts),
    };
    let proxy_router = Router::new()
        .fallback(any(proxy_handler))
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_url = format!("http://{proxy_addr}");
    let _proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let alice_cfg = harness.work_dir.path().join("alice_s4");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceScenario4Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s4@veil.test",
            "AlicePass!99",
            "dev_alice_s4",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Rotation_Rollback_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, initial_blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Key_Rotation_Doc.txt",
            "/Finance/Key_Rotation_Doc.txt",
            b"Initial v1 content before key rotation.",
        )
        .await;

    let state = harness.desktop_state_with_server_url(&alice_cfg, &proxy_url);
    let session_id = harness
        .login_desktop(&state, "alice-s4@veil.test", "AlicePass!99", &alice_totp)
        .await;

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let backend = harness.nextcloud_backend();
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    backend.mount_workspace(&storage_ws).await.unwrap();

    // 4a. Successful key rotation (v1 -> v2)
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s4".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    assert_eq!(opened.document.key_version, 1);

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Rotated v2 content committed atomically.".to_owned(),
                },
            },
        )
        .unwrap();

    let rotated = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s4".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    assert!(rotated.rotated);
    assert_eq!(rotated.previous_key_version, 1);
    assert_eq!(rotated.key_version, 2);
    assert_eq!(rotated.previous_opaque_blob_id, initial_blob_id);
    assert_ne!(rotated.opaque_blob_id, initial_blob_id);
    assert_eq!(
        rotated.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert_eq!(rotated.wk_version, Some(1));
    assert_eq!(rotated.revoked_previous_envelopes, 0);
    assert_eq!(rotated.stored_new_envelopes, 0);
    assert!(rotated.manifest_revision.is_some());

    // Old blob must be deleted; new rotated blob must exist and manifest must point to it.
    let blobs_after_v2 = backend.list_blobs(&storage_ws).await.unwrap();
    let blob_ids_v2: Vec<&str> = blobs_after_v2.iter().map(|b| b.id.as_str()).collect();
    assert!(!blob_ids_v2.contains(&initial_blob_id.as_str()));
    assert!(blob_ids_v2.contains(&rotated.opaque_blob_id.as_str()));

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_alice_s4".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
        })
        .await
        .unwrap();
    let entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Finance/Key_Rotation_Doc.txt")
        .unwrap();
    assert_eq!(entry.opaque_blob_id, rotated.opaque_blob_id);

    // 4b. Policy-triggered automatic rotation (v2 -> v3 even with rotate_key: false)
    editor_io.set_save_policy(EditorSavePolicy {
        rotate_key_on_every_save: true,
        rotate_after_revision_interval: None,
    });
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Policy-rotated v3 content.".to_owned(),
                },
            },
        )
        .unwrap();
    let policy_rotated = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s4".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(policy_rotated.rotated);
    assert_eq!(policy_rotated.previous_key_version, 2);
    assert_eq!(policy_rotated.key_version, 3);
    assert_ne!(policy_rotated.opaque_blob_id, rotated.opaque_blob_id);

    // 4c. Crash-safe rollback on injected POST /v1/keys/rotate failure!
    let blobs_before_fail = backend.list_blobs(&storage_ws).await.unwrap();
    let expected_blob_ids: Vec<String> = blobs_before_fail
        .iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    let v3_addr = BlobAddress::new(
        storage_ws.clone(),
        BlobId::new(&policy_rotated.opaque_blob_id).unwrap(),
    );
    let (v3_bytes_before, _) = backend
        .get_blob(&v3_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Uncommitted v4 edit that must roll back.".to_owned(),
                },
            },
        )
        .unwrap();

    // 4c-i: Definitive 409 rejection -> uncommitted staged blob MUST be rolled back/deleted!
    fail_rotate.store(1, Ordering::SeqCst);
    let failed_409 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s4".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await;
    fail_rotate.store(0, Ordering::SeqCst);

    assert!(
        matches!(
            failed_409,
            Err(DesktopError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "injected_definitive_rejection"
        ),
        "expected injected 409 definitive rejection, got: {failed_409:?}"
    );
    assert!(rotate_attempts.load(Ordering::SeqCst) >= 3);

    // Prove ZERO uncommitted orphan blob exists in storage after definitive 4xx and v3 is untouched!
    let blobs_after_409 = backend.list_blobs(&storage_ws).await.unwrap();
    let actual_blob_ids_409: Vec<String> = blobs_after_409
        .iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert_eq!(
        actual_blob_ids_409, expected_blob_ids,
        "uncommitted rotated blob MUST be rolled back/deleted on definitive 4xx server rejection"
    );

    // 4c-ii: Ambiguous HTTP 500 server failure -> staged blob MUST be preserved (ADR-005 §3.5.2),
    // while v3 blob bytes remain 100% untouched!
    fail_rotate.store(2, Ordering::SeqCst);
    let failed_500 = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s4".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await;
    fail_rotate.store(0, Ordering::SeqCst);

    assert!(
        matches!(
            failed_500,
            Err(DesktopError::Server {
                status: 500,
                ref code,
                ..
            }) if code == "injected_rotation_failure"
        ),
        "expected injected 500 server failure, got: {failed_500:?}"
    );
    let blobs_after_500 = backend.list_blobs(&storage_ws).await.unwrap();
    assert_eq!(
        blobs_after_500.len(),
        expected_blob_ids.len() + 1,
        "ambiguous HTTP 500 rotation failure MUST preserve staged blob rather than deleting it"
    );

    let (v3_bytes_after, _) = backend
        .get_blob(&v3_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(v3_bytes_after, v3_bytes_before);

    // Close and re-open cleanly: must still decrypt v3 ("Policy-rotated v3 content.") with key_version == 3!
    let _ = editor_io
        .close_document(
            &state,
            &editor,
            EditorIoCloseRequest {
                document_session_id: doc_id,
                close_document_session: true,
            },
        )
        .unwrap();
    let reopened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: res_id,
                device_id: Some("dev_alice_s4".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(reopened.document.key_version, 3);
    assert_eq!(
        reopened.buffer.content,
        EditableDocumentContent::Txt {
            text: "Policy-rotated v3 content.".to_owned(),
        }
    );
}

// ---------------------------------------------------------------------------
// Scenario 5: Optimistic Concurrency Conflict (IfMatch) Preserves Remote Blob
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_5_optimistic_concurrency_conflict_preserves_remote_ciphertext_without_disk_leak()
{
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s5");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceScenario5Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s5@veil.test",
            "AlicePass!99",
            "dev_alice_s5",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Conflict_Test_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Concurrent.txt",
            "/Docs/Concurrent.txt",
            b"Base revision before concurrent edit.",
        )
        .await;

    let state = harness.desktop_state(&alice_cfg);
    let session_id = harness
        .login_desktop(&state, "alice-s5@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some("dev_alice_s5".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    let local_edit_sentinel = b"LOCAL_CONFLICT_SENTINEL_MUST_NOT_TOUCH_DISK_5544";
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: String::from_utf8(local_edit_sentinel.to_vec()).unwrap(),
                },
            },
        )
        .unwrap();

    // Simulate out-of-band remote write directly on StorageBackend (advances version token)
    let backend = harness.nextcloud_backend();
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    backend.mount_workspace(&storage_ws).await.unwrap();
    let blob_addr = BlobAddress::new(storage_ws.clone(), BlobId::new(&blob_id).unwrap());
    let (mut remote_ciphertext, _) = backend
        .get_blob(&blob_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    remote_ciphertext.extend_from_slice(b"REMOTE_CONCURRENT_CIPHERTEXT_TAIL_BYTES");
    let _ = backend
        .put_blob_atomic(
            &blob_addr,
            BlobStream::from_bytes(remote_ciphertext.clone()),
            WriteCondition::Any,
        )
        .await
        .unwrap();

    // Standard save must fail cleanly with storage_conflict
    let std_err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s5".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(std_err.is_conflict(), "expected conflict, got: {std_err:?}");
    assert_eq!(std_err.ipc_code(), "storage_conflict");

    // Rotating save must ALSO fail cleanly with storage_conflict before mutating remote/server
    let rot_err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s5".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(rot_err.is_conflict(), "expected conflict, got: {rot_err:?}");
    assert_eq!(rot_err.ipc_code(), "storage_conflict");

    // Remote ciphertext MUST remain byte-for-byte untouched and zero plaintext written to disk
    let (after_bytes, _) = backend
        .get_blob(&blob_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(after_bytes, remote_ciphertext);
    assert_zero_plaintext_fragments_on_disk(
        &[harness.sync_root.path(), alice_cfg.as_path()],
        &[local_edit_sentinel],
    );
}

// ---------------------------------------------------------------------------
// Scenario 6: ViewOnly / .pdf Rejection, Session Continuity Race, & Full Zeroization
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_6_view_only_pdf_session_race_rejection_and_lifecycle_zeroization() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s6");
    let bob_cfg = harness.work_dir.path().join("bob_s6");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();

    let alice_pass = "AliceScenario6Pass!42";
    let bob_pass = "BobScenario6Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s6@veil.test",
            "AlicePass!99",
            "dev_alice_s6",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-s6@veil.test",
            "BobStrongPass!99",
            "dev_bob_s6",
            bob_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "viewer")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Security_Zeroize_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (txt_a_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DocA.txt",
            "/Docs/DocA.txt",
            b"Document A editable secret text.",
        )
        .await;
    let (txt_b_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DocB.txt",
            "/Docs/DocB.txt",
            b"Document B editable secret text.",
        )
        .await;
    let (pdf_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Board_Memo.pdf",
            "/Docs/Board_Memo.pdf",
            b"%PDF-1.4\n1 0 obj <<>> endobj\n%%EOF\n",
        )
        .await;

    // Onboard ViewOnly Bob with O(1) WKEK wrap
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
                &ws_id,
                "--user-id",
                &bob_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // 6a. ViewOnly user (Bob) rejected fail-closed on BOTH open_editable_document and save_document
    let bob_state = harness.desktop_state(&bob_cfg);
    let bob_session = harness
        .login_desktop(
            &bob_state,
            "bob-s6@veil.test",
            "BobStrongPass!99",
            &bob_totp,
        )
        .await;
    let bob_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _bob_ed_hook = bob_editor.attach_to_desktop_state(&bob_state);
    let bob_io = Arc::new(EditorIoService::new());
    let _bob_io_hook = bob_io.attach_to_desktop_state(&bob_state);

    let bob_open_err = bob_io
        .open_editable_document(
            &bob_state,
            &bob_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_a_res.clone(),
                device_id: Some("dev_bob_s6".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_session),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            bob_open_err,
            DesktopError::CapabilityDenied(_) | DesktopError::Server { status: 403, .. }
        ),
        "ViewOnly user must be denied editable open: {bob_open_err:?}"
    );
    assert_eq!(bob_io.active_channel_count(), 0);
    assert_eq!(bob_editor.active_session_count(), 0);

    // Bob opens via regular ViewOnly open_document_session -> save_document MUST fail closed!
    let bob_view_doc = bob_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: txt_a_res.clone(),
            device_id: Some("dev_bob_s6".to_owned()),
            passphrase: Some(SecretText::new(bob_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(bob_view_doc.access_mode, CapabilityAccessMode::ViewOnly);
    let bob_save_err = bob_io
        .save_document(
            &bob_state,
            &bob_editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_view_doc.document_session_id,
                passphrase: Some(SecretText::new(bob_pass)),
                device_id: Some("dev_bob_s6".to_owned()),
                expected_session_id: Some(bob_session),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(bob_save_err, DesktopError::CapabilityDenied(_)));

    // 6b. Editable owner (Alice): .pdf rejected fail-closed on open_editable_document AND save_document
    let alice_state = harness.desktop_state(&alice_cfg);
    let alice_session = harness
        .login_desktop(
            &alice_state,
            "alice-s6@veil.test",
            "AlicePass!99",
            &alice_totp,
        )
        .await;
    let alice_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _alice_ed_hook = alice_editor.attach_to_desktop_state(&alice_state);
    let alice_io = Arc::new(EditorIoService::new());
    let _alice_io_hook = alice_io.attach_to_desktop_state(&alice_state);

    let pdf_open_err = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: pdf_res.clone(),
                device_id: Some("dev_alice_s6".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(pdf_open_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(alice_state.open_document_session_count(), 0);
    assert_eq!(alice_editor.active_session_count(), 0);
    assert_eq!(alice_io.active_channel_count(), 0);

    let opened_pdf = alice_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: pdf_res,
            device_id: Some("dev_alice_s6".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let pdf_save_err = alice_io
        .save_document(
            &alice_state,
            &alice_editor,
            EditorSaveDocumentRequest {
                document_session_id: opened_pdf.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s6".to_owned()),
                expected_session_id: Some(alice_session),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(pdf_save_err, DesktopError::CapabilityDenied(_)));
    let _ = alice_state.close_document_session(opened_pdf.document_session_id);

    // 6c. expected_session_id mismatch rejection
    let open_a = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_a_res.clone(),
                device_id: Some("dev_alice_s6".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let obs_a = alice_io
        .channel_purge_observer(open_a.document.document_session_id)
        .unwrap();
    assert!(!obs_a.is_fully_purged());

    let wrong_session_err = alice_io
        .save_document(
            &alice_state,
            &alice_editor,
            EditorSaveDocumentRequest {
                document_session_id: open_a.document.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s6".to_owned()),
                expected_session_id: Some(Uuid::new_v4()),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(wrong_session_err, DesktopError::SessionLocked(_)));

    // 6d. Document switch immediately purges DocA buffers, pipes, and keys
    let open_b = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_b_res.clone(),
                device_id: Some("dev_alice_s6".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(open_b.purged_previous_sessions, 1);
    assert!(
        obs_a.is_fully_purged(),
        "DocA in-memory pipe token & staging buffer must be purged on document switch"
    );
    assert!(!alice_editor.is_session_open(open_a.document.document_session_id));

    // 6e. Workspace switch immediately purges DocB buffers, pipes, and keys
    let obs_b = alice_io
        .channel_purge_observer(open_b.document.document_session_id)
        .unwrap();
    assert!(!obs_b.is_fully_purged());
    let ws_purge = alice_state.purge_documents_for_workspace_switch();
    assert_eq!(ws_purge.purged_document_sessions, 1);
    assert!(
        obs_b.is_fully_purged(),
        "DocB in-memory pipe must be purged on workspace switch"
    );
    assert_eq!(alice_io.active_channel_count(), 0);
    assert_eq!(alice_editor.active_session_count(), 0);

    // 6f. Lock session immediately purges everything AND blocks subsequent save
    let open_lock = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_a_res.clone(),
                device_id: Some("dev_alice_s6".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let obs_lock = alice_io
        .channel_purge_observer(open_lock.document.document_session_id)
        .unwrap();
    let _ = alice_state.lock_session();
    assert!(obs_lock.is_fully_purged());
    assert_eq!(alice_io.active_channel_count(), 0);
    assert_eq!(alice_editor.active_session_count(), 0);

    let post_lock_save_err = alice_io
        .save_document(
            &alice_state,
            &alice_editor,
            EditorSaveDocumentRequest {
                document_session_id: open_lock.document.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s6".to_owned()),
                expected_session_id: Some(alice_session),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(post_lock_save_err, DesktopError::SessionLocked(_)));

    // 6g. Re-authenticate, open, then logout -> immediately purges all buffers, pipes, and keys
    let alice_session_2 = harness
        .login_desktop(
            &alice_state,
            "alice-s6@veil.test",
            "AlicePass!99",
            &alice_totp,
        )
        .await;
    let open_logout = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: txt_a_res,
                device_id: Some("dev_alice_s6".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_session_2),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let obs_logout = alice_io
        .channel_purge_observer(open_logout.document.document_session_id)
        .unwrap();
    assert!(!obs_logout.is_fully_purged());
    let _ = alice_state.logout().await.unwrap();
    assert!(obs_logout.is_fully_purged());
    assert_eq!(alice_io.active_channel_count(), 0);
    assert_eq!(alice_editor.active_session_count(), 0);
    assert_eq!(alice_state.open_document_session_count(), 0);
}

// ---------------------------------------------------------------------------
// Helpers for Genuine Temp Monitoring & HookedStorageBackend Fault Injection
// ---------------------------------------------------------------------------

fn snapshot_top_level_entries(dir: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        out.insert(entry.path());
    }
    out
}

fn assert_no_new_temp_dir_leaks(
    sys_temp: &Path,
    before: &BTreeSet<PathBuf>,
    sentinels: &[&[u8]],
    doc_name: &str,
) {
    let after = snapshot_top_level_entries(sys_temp);
    for path in after.difference(before) {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            assert!(
                !name.contains(doc_name) && !name.starts_with(".~lock."),
                "unexpected editor/document artifact in system temp dir: {}",
                path.display()
            );
        }
        if path.is_file()
            && let Ok(meta) = fs::metadata(path)
            && meta.len() <= 8 * 1024 * 1024
            && let Ok(bytes) = fs::read(path)
        {
            for needle in sentinels {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == *needle),
                    "plaintext sentinel `{}` leaked into system temp file `{}`",
                    String::from_utf8_lossy(needle),
                    path.display()
                );
            }
        }
    }
}

type PutHookFn = dyn Fn(&BlobAddress, &WriteCondition) -> Result<(), StorageError> + Send + Sync;

struct HookedStorageBackend {
    inner: Arc<NextcloudSyncBackend>,
    before_put: Option<Arc<PutHookFn>>,
    after_put: Option<Arc<PutHookFn>>,
}

impl StorageBackend for HookedStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.unmount_workspace(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<StorageWorkspaceId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        self.inner.get_blob(address)
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            if let Some(before) = &self.before_put {
                before(address, &condition)?;
            }
            let cond_copy = condition.clone();
            let meta = self
                .inner
                .put_blob_atomic(address, stream, condition)
                .await?;
            if let Some(after) = &self.after_put {
                after(address, &cond_copy)?;
            }
            Ok(meta)
        })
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
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a StorageWorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.inner.watch_sync_state(workspace_id)
    }
}

// ---------------------------------------------------------------------------
// Scenario 7 [HIGH-2]: Multi-User Key Rotation Preserves Owner & Collaborators
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_7_multi_user_key_rotation_preserves_owner_and_alternating_collaborators() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s7");
    let bob_cfg = harness.work_dir.path().join("bob_s7");
    let charlie_cfg = harness.work_dir.path().join("charlie_s7");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();
    fs::create_dir_all(&charlie_cfg).unwrap();

    let alice_pass = "AliceS7Pass!42";
    let bob_pass = "BobS7Pass!42";
    let charlie_pass = "CharlieS7Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s7@veil.test",
            "AlicePass!99",
            "dev_alice_s7",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-s7@veil.test",
            "BobStrongPass!99",
            "dev_bob_s7",
            bob_pass,
        )
        .await;
    let (charlie_id, charlie_totp) = harness
        .provision_user(
            &charlie_cfg,
            "charlie-s7@veil.test",
            "CharliePass!99",
            "dev_charlie_s7",
            charlie_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "admin")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &charlie_id, "viewer")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "MultiUser_Rotate_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    // Owner Alice uploads restricted document (notice Owner is NOT added to shares:<res_id> by CLI encrypt)
    let (res_id, _) = harness
        .upload_restricted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "SharedBoard.txt",
            "/Board/SharedBoard.txt",
            b"Initial owner Alice v1 text.",
        )
        .await;

    // Share workspace manifest + document with Admin Bob and Viewer Charlie
    for target_user in [&bob_id, &charlie_id] {
        harness.advance_totp_window();
        let sc1 = harness.generate_totp_code(&alice_totp);
        let mut s1 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc1]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    "res_workspace_manifest",
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s1,
            )
            .await;

        harness.advance_totp_window();
        let sc2 = harness.generate_totp_code(&alice_totp);
        let mut s2 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc2]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    &res_id,
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s2,
            )
            .await;
    }

    let alice_state = harness.desktop_state(&alice_cfg);
    let alice_sess = harness
        .login_desktop(
            &alice_state,
            "alice-s7@veil.test",
            "AlicePass!99",
            &alice_totp,
        )
        .await;
    let alice_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ah1 = alice_editor.attach_to_desktop_state(&alice_state);
    let alice_io = Arc::new(EditorIoService::new());
    let _ah2 = alice_io.attach_to_desktop_state(&alice_state);

    let bob_state = harness.desktop_state(&bob_cfg);
    let bob_sess = harness
        .login_desktop(
            &bob_state,
            "bob-s7@veil.test",
            "BobStrongPass!99",
            &bob_totp,
        )
        .await;
    let bob_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _bh1 = bob_editor.attach_to_desktop_state(&bob_state);
    let bob_io = Arc::new(EditorIoService::new());
    let _bh2 = bob_io.attach_to_desktop_state(&bob_state);

    let charlie_state = harness.desktop_state(&charlie_cfg);
    let _charlie_sess = harness
        .login_desktop(
            &charlie_state,
            "charlie-s7@veil.test",
            "CharliePass!99",
            &charlie_totp,
        )
        .await;

    // 1. Admin Bob opens & rotates keys (v1 -> v2) WITHOUT passing additional_recipient_users!
    let bob_open_1 = bob_io
        .open_editable_document(
            &bob_state,
            &bob_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s7".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_editor
        .apply_edit(
            &bob_state,
            EditorApplyEditRequest {
                document_session_id: bob_open_1.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob Admin rotated v2 text.".to_owned(),
                },
            },
        )
        .unwrap();
    let bob_rot_1 = bob_io
        .save_document(
            &bob_state,
            &bob_editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_open_1.document.document_session_id,
                passphrase: Some(SecretText::new(bob_pass)),
                device_id: Some("dev_bob_s7".to_owned()),
                expected_session_id: Some(bob_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_rot_1.key_version, 2);
    assert_eq!(
        bob_rot_1.stored_new_envelopes, 3,
        "Bob's rotation must preserve Owner Alice, Admin Bob, and Viewer Charlie"
    );

    // 2. Owner Alice MUST still open & decrypt v2, then edit & rotate (v2 -> v3)!
    let alice_open_2 = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s7".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(alice_open_2.document.key_version, 2);
    assert_eq!(
        alice_open_2.buffer.content,
        EditableDocumentContent::Txt {
            text: "Bob Admin rotated v2 text.".to_owned(),
        }
    );

    let _ = alice_editor
        .apply_edit(
            &alice_state,
            EditorApplyEditRequest {
                document_session_id: alice_open_2.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice Owner rotated v3 text.".to_owned(),
                },
            },
        )
        .unwrap();
    let alice_rot_2 = alice_io
        .save_document(
            &alice_state,
            &alice_editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_open_2.document.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s7".to_owned()),
                expected_session_id: Some(alice_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(alice_rot_2.key_version, 3);
    assert_eq!(alice_rot_2.stored_new_envelopes, 3);

    // 3. Admin Bob MUST still open & decrypt v3 (Bob was NOT dropped from shares by his own rotation)!
    let bob_open_3 = bob_io
        .open_editable_document(
            &bob_state,
            &bob_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s7".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_open_3.document.key_version, 3);
    assert_eq!(
        bob_open_3.buffer.content,
        EditableDocumentContent::Txt {
            text: "Alice Owner rotated v3 text.".to_owned(),
        }
    );

    // 4. Viewer Charlie MUST also still open v3 in view-only mode!
    let charlie_view = charlie_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some("dev_charlie_s7".to_owned()),
            passphrase: Some(SecretText::new(charlie_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(charlie_view.key_version, 3);
    assert_eq!(charlie_view.access_mode, CapabilityAccessMode::ViewOnly);
}

// ---------------------------------------------------------------------------
// Scenario 8 [HIGH-3]: Lock Session Right After put_blob_atomic(IfNotExists)
// Rolls Back Uncommitted Blob Without Calling POST /v1/keys/rotate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_8_lock_session_mid_rotation_after_put_blob_atomic_rolls_back_without_rotating_server()
 {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let fail_rotate = Arc::new(AtomicUsize::new(0));
    let rotate_attempts = Arc::new(AtomicUsize::new(0));
    let proxy_state = FaultProxyState {
        upstream_url: harness.server_url.clone(),
        http: Client::new(),
        fail_rotate: Arc::clone(&fail_rotate),
        rotate_attempts: Arc::clone(&rotate_attempts),
    };
    let proxy_router = Router::new()
        .fallback(any(proxy_handler))
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let _proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let alice_cfg = harness.work_dir.path().join("alice_s8");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceS8Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s8@veil.test",
            "AlicePass!99",
            "dev_alice_s8",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "LockRace_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "LockRace.txt",
            "/Docs/LockRace.txt",
            b"Original v1 before lock race.",
        )
        .await;

    let state = harness.desktop_state_with_server_url(&alice_cfg, &proxy_url);
    let session_id = harness
        .login_desktop(&state, "alice-s8@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s8".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Should NEVER commit after lock_session!".to_owned(),
                },
            },
        )
        .unwrap();

    let inner_backend = Arc::new(harness.nextcloud_backend());
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    inner_backend.mount_workspace(&storage_ws).await.unwrap();
    let blobs_before: Vec<String> = inner_backend
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();

    // Inject hook: the exact moment `put_blob_atomic(IfNotExists)` commits the new rotated blob,
    // lock the desktop session!
    let state_for_hook = Arc::clone(&state);
    let triggered = Arc::new(AtomicBool::new(false));
    let triggered_clone = Arc::clone(&triggered);
    let hooked = Arc::new(HookedStorageBackend {
        inner: Arc::clone(&inner_backend),
        before_put: None,
        after_put: Some(Arc::new(move |_addr, cond| {
            if matches!(cond, WriteCondition::IfNotExists)
                && !triggered_clone.swap(true, Ordering::SeqCst)
            {
                let _ = state_for_hook.lock_session();
            }
            Ok(())
        })),
    });
    state.set_storage_backend(Some(hooked));

    let save_err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s8".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap_err();

    assert!(triggered.load(Ordering::SeqCst), "hook must have fired");
    assert!(
        matches!(save_err, DesktopError::SessionLocked(_)),
        "expected SessionLocked after mid-rotation lock_session, got: {save_err:?}"
    );
    assert_eq!(
        rotate_attempts.load(Ordering::SeqCst),
        0,
        "POST /v1/keys/rotate MUST NOT be called after session locked"
    );

    // Uncommitted new blob MUST be rolled back/deleted!
    let blobs_after: Vec<String> = inner_backend
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert_eq!(blobs_after, blobs_before);

    // Re-authenticate and confirm original v1 document is untouched
    state.set_storage_backend(None);
    let session_2 = harness
        .login_desktop(&state, "alice-s8@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let reopened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: res_id,
                device_id: Some("dev_alice_s8".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_2),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(reopened.document.key_version, 1);
    assert_eq!(
        reopened.buffer.content,
        EditableDocumentContent::Txt {
            text: "Original v1 before lock race.".to_owned(),
        }
    );
}

// ---------------------------------------------------------------------------
// Scenario 9 [MEDIUM-1]: Post-Rotation Manifest Update Failure Syncs Local State
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_9_post_rotation_manifest_update_failure_syncs_local_editor_session() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s9");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceS9Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s9@veil.test",
            "AlicePass!99",
            "dev_alice_s9",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "ManifestFail_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, initial_blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "ManifestSync.txt",
            "/Docs/ManifestSync.txt",
            b"Initial v1 content.",
        )
        .await;

    let state = harness.desktop_state(&alice_cfg);
    let session_id = harness
        .login_desktop(&state, "alice-s9@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s9".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Rotated v2 despite manifest failure.".to_owned(),
                },
            },
        )
        .unwrap();

    // Inject failure on the 2nd `put_blob_atomic` (the fresh manifest blob staging put) while
    // allowing the 1st `IfNotExists` put (the new rotated document blob) to succeed!
    let inner_backend = Arc::new(harness.nextcloud_backend());
    let fail_manifest = Arc::new(AtomicBool::new(true));
    let fail_manifest_clone = Arc::clone(&fail_manifest);
    let put_counter = Arc::new(AtomicUsize::new(0));
    let put_counter_clone = Arc::clone(&put_counter);
    let hooked = Arc::new(HookedStorageBackend {
        inner: Arc::clone(&inner_backend),
        before_put: Some(Arc::new(move |_addr, cond| {
            let n = put_counter_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if fail_manifest_clone.load(Ordering::SeqCst)
                && (matches!(cond, WriteCondition::IfMatch(_)) || n >= 2)
            {
                return Err(StorageError::BackendUnavailable(
                    "simulated transient manifest storage outage".to_owned(),
                ));
            }
            Ok(())
        })),
        after_put: None,
    });
    state.set_storage_backend(Some(hooked));

    let manifest_err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s9".to_owned()),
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
        matches!(manifest_err, DesktopError::Storage(_)),
        "expected Storage error on manifest update, got: {manifest_err:?}"
    );

    // Local DesktopAppState MUST ALREADY be synced to key_version 2 & new rotated opaque_blob_id!
    let snap = state.session_state();
    let local_doc = snap
        .open_document_sessions
        .iter()
        .find(|d| d.document_session_id == doc_id)
        .unwrap();
    assert_eq!(local_doc.key_version, 2);
    assert_ne!(local_doc.opaque_blob_id, initial_blob_id);

    // Clear fault injection: subsequent save from the SAME open session MUST succeed cleanly
    // (proving the session was NOT wedged in permanent Conflict) and reconcile the manifest!
    fail_manifest.store(false, Ordering::SeqCst);
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Follow-up v3 save reconciles manifest cleanly.".to_owned(),
                },
            },
        )
        .unwrap();
    let recovered = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s9".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(recovered.key_version, 3);
    assert!(recovered.manifest_revision.is_some());
}

// ---------------------------------------------------------------------------
// Scenario 10 [MEDIUM-2]: Concurrent Standard Save Mid-Rotation Rolls Back
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_10_concurrent_standard_save_mid_rotation_rolls_back_and_surfaces_conflict() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let fail_rotate = Arc::new(AtomicUsize::new(0));
    let rotate_attempts = Arc::new(AtomicUsize::new(0));
    let proxy_state = FaultProxyState {
        upstream_url: harness.server_url.clone(),
        http: Client::new(),
        fail_rotate: Arc::clone(&fail_rotate),
        rotate_attempts: Arc::clone(&rotate_attempts),
    };
    let proxy_router = Router::new()
        .fallback(any(proxy_handler))
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let _proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let alice_cfg = harness.work_dir.path().join("alice_s10");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceS10Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s10@veil.test",
            "AlicePass!99",
            "dev_alice_s10",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "ConcurrentRotate_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, old_blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "RaceDoc.txt",
            "/Docs/RaceDoc.txt",
            b"Base v1 text.",
        )
        .await;

    let state = harness.desktop_state_with_server_url(&alice_cfg, &proxy_url);
    let session_id = harness
        .login_desktop(&state, "alice-s10@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some("dev_alice_s10".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Rotating save that must yield to concurrent standard save.".to_owned(),
                },
            },
        )
        .unwrap();

    let inner_backend = Arc::new(harness.nextcloud_backend());
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    inner_backend.mount_workspace(&storage_ws).await.unwrap();
    let old_blob_addr = BlobAddress::new(storage_ws.clone(), BlobId::new(&old_blob_id).unwrap());
    let blobs_before: Vec<String> = inner_backend
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();

    // Locate the physical blob path inside sync_root so the hook can simulate a concurrent
    // standard save advancing `old_blob_addr`'s version token while rotating `put_blob_atomic` runs.
    let (mut concurrent_bytes, _) = inner_backend
        .get_blob(&old_blob_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    concurrent_bytes.extend_from_slice(b"CONCURRENT_STANDARD_SAVE_BYTES_V2");
    let concurrent_bytes_expected = concurrent_bytes.clone();

    let old_blob_disk_path = inner_backend.blob_path(&old_blob_addr).unwrap();
    assert!(old_blob_disk_path.exists());

    let race_injected = Arc::new(AtomicBool::new(false));
    let race_injected_clone = Arc::clone(&race_injected);
    let hooked = Arc::new(HookedStorageBackend {
        inner: Arc::clone(&inner_backend),
        before_put: None,
        after_put: Some(Arc::new(move |_addr, cond| {
            if matches!(cond, WriteCondition::IfNotExists)
                && !race_injected_clone.swap(true, Ordering::SeqCst)
            {
                // Concurrent standard save lands right after Step A1 and BEFORE Step A2!
                fs::write(&old_blob_disk_path, &concurrent_bytes).unwrap();
            }
            Ok(())
        })),
    });
    state.set_storage_backend(Some(hooked));

    let err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s10".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();

    assert!(race_injected.load(Ordering::SeqCst));
    assert!(err.is_conflict(), "expected storage_conflict, got: {err:?}");
    assert_eq!(err.ipc_code(), "storage_conflict");
    assert_eq!(
        rotate_attempts.load(Ordering::SeqCst),
        0,
        "POST /v1/keys/rotate MUST NOT be called when old blob changed concurrently"
    );

    // Uncommitted new rotated blob MUST be rolled back/deleted!
    let blobs_after: Vec<String> = inner_backend
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert_eq!(blobs_after, blobs_before);

    // Concurrent standard save on `old_blob_addr` MUST be preserved untouched!
    let (preserved_bytes, _) = inner_backend
        .get_blob(&old_blob_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(preserved_bytes, concurrent_bytes_expected);
}

// ---------------------------------------------------------------------------
// Scenario 11 [LOW-3 + LOW-5]: Failed Open Preserves Unsaved Edits &
// Clock-Skew Save Clamping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scenario_11_failed_open_preserves_unsaved_editor_session_and_clock_skew_save_succeeds() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s11");
    fs::create_dir_all(&alice_cfg).unwrap();
    let alice_pass = "AliceS11Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s11@veil.test",
            "AlicePass!99",
            "dev_alice_s11",
            alice_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "EdgeCases_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (doc_a_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DraftA.txt",
            "/Docs/DraftA.txt",
            b"Initial draft A.",
        )
        .await;
    let (doc_b_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DraftB.txt",
            "/Docs/DraftB.txt",
            b"Initial draft B.",
        )
        .await;
    let (pdf_res, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "ReadOnly.pdf",
            "/Docs/ReadOnly.pdf",
            b"%PDF-1.4\n%%EOF\n",
        )
        .await;

    let state = harness.desktop_state(&alice_cfg);
    let session_id = harness
        .login_desktop(&state, "alice-s11@veil.test", "AlicePass!99", &alice_totp)
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    let opened_a = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: doc_a_res.clone(),
                device_id: Some("dev_alice_s11".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_a_id = opened_a.document.document_session_id;
    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_a_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "CRITICAL UNSAVED EDITS IN DRAFT A".to_owned(),
                },
            },
        )
        .unwrap();

    // Failed open #1: .pdf with close_previous_editor_sessions = true MUST NOT destroy DraftA!
    let pdf_err = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: pdf_res,
                device_id: Some("dev_alice_s11".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(pdf_err, DesktopError::CapabilityDenied(_)));
    assert!(editor.is_session_open(doc_a_id));
    assert_eq!(editor_io.active_channel_count(), 1);

    // Failed open #2: wrong passphrase with close_previous_editor_sessions = true MUST NOT destroy DraftA!
    let bad_pass_err = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: doc_b_res,
                device_id: Some("dev_alice_s11".to_owned()),
                passphrase: Some(SecretText::new("WrongPassphrase!00")),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        bad_pass_err,
        DesktopError::Crypto(_) | DesktopError::Config(_)
    ));
    let still_open = editor.get_buffer(&state, doc_a_id).unwrap();
    assert!(still_open.dirty);
    assert_eq!(
        still_open.content,
        EditableDocumentContent::Txt {
            text: "CRITICAL UNSAVED EDITS IN DRAFT A".to_owned(),
        }
    );

    // [LOW-3] Simulate local desktop clock lagging 15s behind document `created_at`
    // (within capability claim 30s skew tolerance, yet strictly before `meta.created_at`):
    // save MUST clamp `effective_save_ts = save_ts.max(meta.created_at)` and succeed cleanly!
    let harness_clk_for_skew = Arc::clone(&harness.clock);
    let skewed_state = Arc::new(
        DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: harness.server_url.clone(),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: alice_cfg.clone(),
                sync_root: Some(harness.sync_root.path().to_path_buf()),
                storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                    sync_root: None,
                },
                sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            Arc::new(move || harness_clk_for_skew.now() - chrono::Duration::seconds(15)),
        )
        .unwrap(),
    );
    let skewed_sess = harness
        .login_desktop(
            &skewed_state,
            "alice-s11@veil.test",
            "AlicePass!99",
            &alice_totp,
        )
        .await;
    // Upload a fresh document at the current `harness.clock.now()` so its `created_at` is
    // strictly 15 seconds ahead of `skewed_state`'s local clock!
    let (skew_res_id, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &opened_a.document.workspace_id,
            alice_pass,
            &alice_totp,
            "ClockSkewDoc.txt",
            "/Docs/ClockSkewDoc.txt",
            b"Created at T, saved at T-15s.",
        )
        .await;

    let skewed_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _sh1 = skewed_editor.attach_to_desktop_state(&skewed_state);
    let skewed_io = Arc::new(EditorIoService::new());
    let _sh2 = skewed_io.attach_to_desktop_state(&skewed_state);

    let skewed_open = skewed_io
        .open_editable_document(
            &skewed_state,
            &skewed_editor,
            EditorIoOpenRequest {
                workspace_id: opened_a.document.workspace_id,
                resource_id: skew_res_id,
                device_id: Some("dev_alice_s11".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(skewed_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = skewed_editor
        .apply_edit(
            &skewed_state,
            EditorApplyEditRequest {
                document_session_id: skewed_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Saved cleanly despite -15s local clock skew.".to_owned(),
                },
            },
        )
        .unwrap();
    let skewed_save = skewed_io
        .save_document(
            &skewed_state,
            &skewed_editor,
            EditorSaveDocumentRequest {
                document_session_id: skewed_open.document.document_session_id,
                passphrase: Some(SecretText::new(alice_pass)),
                device_id: Some("dev_alice_s11".to_owned()),
                expected_session_id: Some(skewed_sess),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(skewed_save.document_version, 2);
}

// ---------------------------------------------------------------------------
// Scenario 12 [HIGH-1]: Resource-Revoked Collaborator Is NEVER Resurrected on
// Key Rotation & Is Pruned From WorkspaceManifest `shares:<resource_id>`
// ---------------------------------------------------------------------------

async fn read_manifest_shares_for_resource(
    harness: &EditorIoHarness,
    config_dir: &Path,
    ws_id: &str,
    device_id_str: &str,
    passphrase: &str,
    totp_secret: &str,
    resource_id: &str,
) -> BTreeSet<String> {
    let store = SessionStore::new(config_dir.to_path_buf());
    let mut session = store.load_required().unwrap();
    harness.advance_totp_window();
    let totp_code = harness.generate_totp_code(totp_secret);
    let step_up_resp: Value = harness
        .http
        .post(harness.url("/v1/auth/totp/verify"))
        .bearer_auth(session.access_token.expose_secret())
        .json(&json!({ "code": totp_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    session.step_up_token = Some(SecretText::new(
        step_up_resp["step_up_token"].as_str().unwrap(),
    ));
    let core_ws = veil_core::WorkspaceId::new(ws_id).unwrap();
    let manifest_res =
        veil_core::ResourceId::new(veil_cli::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID)
            .unwrap();
    let dev_id = veil_core::DeviceId::new(device_id_str).unwrap();

    let registry = veil_crypto::PurgeRegistry::new();
    let keystore =
        veil_cli::EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let pass = SecretText::new(passphrase);
    let keypair_handle = registry.register_secret(keystore.unlock(&pass, &registry).unwrap());
    let api = veil_cli::VeilApiClient::new(&harness.server_url)
        .unwrap()
        .with_clock(harness.cli_clock())
        .with_dpop_signer(dev_id.clone(), keypair_handle.clone());

    let retrieved = veil_cli::ephemeral_retrieve_verified(
        &api,
        &store,
        &session,
        None,
        &core_ws,
        &manifest_res,
        &dev_id,
        None,
        harness.clock.now(),
    )
    .await
    .unwrap();
    let env = veil_cli::envelope_codec::find_active_device_envelope(
        &retrieved.envelopes,
        device_id_str,
        retrieved.current_key_version,
    )
    .unwrap();

    let (wkek_buf, _cipher) = keypair_handle
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                env,
                kp,
                ws_id,
                device_id_str,
                retrieved.current_key_version,
                veil_crypto::MemoryLockPolicy::NoLock,
            )
        })
        .unwrap();
    let wkek = veil_crypto::PayloadKey::from_secret_buffer(wkek_buf).unwrap();

    let backend = harness.nextcloud_backend();
    let storage_ws = StorageWorkspaceId::new(ws_id).unwrap();
    backend.mount_workspace(&storage_ws).await.unwrap();
    let manifest_addr =
        BlobAddress::new(storage_ws, BlobId::new(&retrieved.current_blob_id).unwrap());
    let (manifest_bytes, _) = backend
        .get_blob(&manifest_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    let crypto_ws = veil_crypto::WorkspaceId::parse(ws_id).unwrap();
    let encrypted = veil_crypto::EncryptedWorkspaceManifest::from_bytes(&manifest_bytes).unwrap();
    let manifest = encrypted
        .open(
            &crypto_ws,
            &wkek,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap();

    manifest
        .custom_attributes
        .get(&format!("shares:{resource_id}"))
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn scenario_12_resource_revoked_collaborator_is_not_resurrected_on_key_rotation() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s12");
    let bob_cfg = harness.work_dir.path().join("bob_s12");
    let charlie_cfg = harness.work_dir.path().join("charlie_s12");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();
    fs::create_dir_all(&charlie_cfg).unwrap();

    let alice_pass = "AliceS12Pass!42";
    let bob_pass = "BobS12Pass!42";
    let charlie_pass = "CharlieS12Pass!42";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s12@veil.test",
            "AlicePass!99",
            "dev_alice_s12",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-s12@veil.test",
            "BobStrongPass!99",
            "dev_bob_s12",
            bob_pass,
        )
        .await;
    let (charlie_id, charlie_totp) = harness
        .provision_user(
            &charlie_cfg,
            "charlie-s12@veil.test",
            "CharliePass!99",
            "dev_charlie_s12",
            charlie_pass,
        )
        .await;

    let ws_id = veil_crypto::WorkspaceId::random().as_str().to_owned();
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "admin")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &charlie_id, "viewer")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Revoke_Rotate_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    // 1. Owner Alice creates restricted Secret.txt and shares manifest + Secret.txt with Bob & Charlie.
    let (res_id, _) = harness
        .upload_restricted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Secret.txt",
            "/Confidential/Secret.txt",
            b"Initial v1 confidential text shared with Bob and Charlie.",
        )
        .await;

    for target_user in [&bob_id, &charlie_id] {
        harness.advance_totp_window();
        let sc1 = harness.generate_totp_code(&alice_totp);
        let mut s1 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc1]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    "res_workspace_manifest",
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s1,
            )
            .await;

        harness.advance_totp_window();
        let sc2 = harness.generate_totp_code(&alice_totp);
        let mut s2 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc2]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    &res_id,
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s2,
            )
            .await;
    }

    // Confirm WorkspaceManifest `shares:<res_id>` contains BOTH Bob and Charlie prior to revocation.
    let shares_before = read_manifest_shares_for_resource(
        &harness,
        &alice_cfg,
        &ws_id,
        "dev_alice_s12",
        alice_pass,
        &alice_totp,
        &res_id,
    )
    .await;
    assert!(
        shares_before.contains(&bob_id) && shares_before.contains(&charlie_id),
        "expected manifest shares before revoke to contain Bob and Charlie, got: {shares_before:?}"
    );

    // 2. Alice revokes Charlie on Secret.txt via POST /v1/workspaces/{ws}/resources/{res}/revoke
    //    (while Charlie retains his workspace Viewer role for other workspace files).
    //    Because Alice enrolled a v3 Ed25519 DPoP device, ADR-005 Phase 2 one-way ratchet
    //    requires a valid X-Veil-Device-Id + X-Veil-DPoP proof on the revoke request.
    let alice_store = SessionStore::new(alice_cfg.clone());
    let alice_cli_session = alice_store.load_required().unwrap();
    harness.advance_totp_window();
    let revoke_totp = harness.generate_totp_code(&alice_totp);
    let step_up_resp: Value = harness
        .http
        .post(harness.url("/v1/auth/totp/verify"))
        .bearer_auth(alice_cli_session.access_token.expose_secret())
        .json(&json!({ "code": revoke_totp }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_step_up = step_up_resp["step_up_token"].as_str().unwrap();

    let alice_dev_id = veil_core::DeviceId::new("dev_alice_s12").unwrap();
    let alice_ks =
        veil_cli::EncryptedDeviceKeystore::load(&alice_store.device_keystore_path(&alice_dev_id))
            .unwrap();
    let alice_reg = veil_crypto::PurgeRegistry::new();
    let alice_kp = alice_ks
        .unlock(&SecretText::new(alice_pass), &alice_reg)
        .unwrap();
    let revoke_path = format!("/v1/workspaces/{ws_id}/resources/{res_id}/revoke");
    let revoke_body_bytes = serde_json::to_vec(&json!({
        "recipient_user_id": charlie_id,
        "device_id": "dev_alice_s12"
    }))
    .unwrap();
    let dpop_ts = harness.clock.now().timestamp();
    let dpop_nonce = [0x42u8; veil_core::dpop::DPOP_NONCE_LEN];
    let dpop_nonce_b64 = veil_core::dpop::encode_b64url_nopad(&dpop_nonce);
    let dpop_transcript = veil_core::dpop::build_http_dpop_transcript(
        "POST",
        &revoke_path,
        alice_dev_id.as_str(),
        &dpop_ts.to_string(),
        &dpop_nonce_b64,
        alice_cli_session.access_token.expose_secret().as_bytes(),
        alice_step_up.as_bytes(),
        &revoke_body_bytes,
    );
    let dpop_sig = alice_kp.sign_ed25519(&dpop_transcript).unwrap();
    let dpop_header =
        veil_core::dpop::format_dpop_proof_header(dpop_ts, &dpop_nonce, &dpop_sig).unwrap();
    drop(alice_kp);

    let revoke_resp = harness
        .http
        .post(harness.url(&revoke_path))
        .bearer_auth(alice_cli_session.access_token.expose_secret())
        .header(STEP_UP_HEADER, alice_step_up)
        .header(veil_cli::DEVICE_ID_HEADER, alice_dev_id.as_str())
        .header(veil_cli::DPOP_HEADER, dpop_header)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(revoke_body_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["revoked_envelopes"], 1);

    // Login desktop states for Alice, Bob, and Charlie.
    let alice_state = harness.desktop_state(&alice_cfg);
    let alice_sess = harness
        .login_desktop(
            &alice_state,
            "alice-s12@veil.test",
            "AlicePass!99",
            &alice_totp,
        )
        .await;
    let alice_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ah1 = alice_editor.attach_to_desktop_state(&alice_state);
    let alice_io = Arc::new(EditorIoService::new());
    let _ah2 = alice_io.attach_to_desktop_state(&alice_state);

    let bob_state = harness.desktop_state(&bob_cfg);
    let bob_sess = harness
        .login_desktop(
            &bob_state,
            "bob-s12@veil.test",
            "BobStrongPass!99",
            &bob_totp,
        )
        .await;
    let bob_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _bh1 = bob_editor.attach_to_desktop_state(&bob_state);
    let bob_io = Arc::new(EditorIoService::new());
    let _bh2 = bob_io.attach_to_desktop_state(&bob_state);

    let charlie_state = harness.desktop_state(&charlie_cfg);
    let _charlie_sess = harness
        .login_desktop(
            &charlie_state,
            "charlie-s12@veil.test",
            "CharliePass!99",
            &charlie_totp,
        )
        .await;

    // Confirm Charlie still has his workspace role (can list manifest entries),
    // yet is denied (`CapabilityDenied`) when attempting to open Secret.txt on key_v1.
    let charlie_listing = charlie_state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_charlie_s12".to_owned()),
            passphrase: Some(SecretText::new(charlie_pass)),
        })
        .await
        .unwrap();
    assert_eq!(charlie_listing.entries.len(), 1);

    let charlie_v1_err = charlie_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some("dev_charlie_s12".to_owned()),
            passphrase: Some(SecretText::new(charlie_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(charlie_v1_err, DesktopError::CapabilityDenied(_)),
        "expected Charlie to be denied on key_v1 after revocation, got: {charlie_v1_err:?}"
    );

    // 3. Admin Bob edits Secret.txt with sensitive post-revocation text and rotates keys (v1 -> v2).
    let bob_open = bob_io
        .open_editable_document(
            &bob_state,
            &bob_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s12".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_editor
        .apply_edit(
            &bob_state,
            EditorApplyEditRequest {
                document_session_id: bob_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "POST-REVOCATION v2 SECRET: CHARLIE MUST NEVER DECRYPT THIS.".to_owned(),
                },
            },
        )
        .unwrap();
    let bob_rot = bob_io
        .save_document(
            &bob_state,
            &bob_editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_open.document.document_session_id,
                passphrase: Some(SecretText::new(bob_pass)),
                device_id: Some("dev_bob_s12".to_owned()),
                expected_session_id: Some(bob_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(bob_rot.rotated);
    assert_eq!(bob_rot.key_version, 2);
    assert_eq!(
        bob_rot.stored_new_envelopes, 2,
        "key_v2 rotation MUST wrap envelopes ONLY for active recipients (Alice + Bob), NEVER resurrected revoked Charlie"
    );

    // 4. Assert Charlie STILL fails with CapabilityDenied on key_v2!
    let charlie_v2_err = charlie_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some("dev_charlie_s12".to_owned()),
            passphrase: Some(SecretText::new(charlie_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(charlie_v2_err, DesktopError::CapabilityDenied(_)),
        "revoked Charlie MUST remain denied on rotated key_v2, got: {charlie_v2_err:?}"
    );

    // 5. Assert Owner Alice and Admin Bob both open & decrypt key_v2 cleanly.
    let alice_v2 = alice_io
        .open_editable_document(
            &alice_state,
            &alice_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_alice_s12".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(alice_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(alice_v2.document.key_version, 2);
    assert_eq!(
        alice_v2.buffer.content,
        EditableDocumentContent::Txt {
            text: "POST-REVOCATION v2 SECRET: CHARLIE MUST NEVER DECRYPT THIS.".to_owned(),
        }
    );

    let bob_v2 = bob_io
        .open_editable_document(
            &bob_state,
            &bob_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s12".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_v2.document.key_version, 2);
    assert_eq!(
        bob_v2.buffer.content,
        EditableDocumentContent::Txt {
            text: "POST-REVOCATION v2 SECRET: CHARLIE MUST NEVER DECRYPT THIS.".to_owned(),
        }
    );

    // 6. Assert WorkspaceManifest `shares:<res_id>` pruned revoked Charlie and retains Alice & Bob.
    let shares_after = read_manifest_shares_for_resource(
        &harness,
        &alice_cfg,
        &ws_id,
        "dev_alice_s12",
        alice_pass,
        &alice_totp,
        &res_id,
    )
    .await;
    assert!(
        !shares_after.contains(&charlie_id),
        "WorkspaceManifest shares:<res_id> MUST prune revoked Charlie after rotation, got: {shares_after:?}"
    );
    assert!(
        shares_after.contains(&alice_id) && shares_after.contains(&bob_id),
        "WorkspaceManifest shares:<res_id> MUST retain active recipients Alice and Bob, got: {shares_after:?}"
    );
}

#[derive(Clone)]
struct DeviceKeyFaultProxyState {
    upstream: String,
    client: Client,
    fail_path_contains: String,
    fail_status: AxumStatusCode,
    enabled: Arc<AtomicBool>,
    rotate_attempts: Arc<AtomicUsize>,
}

async fn device_key_fault_proxy_handler(
    AxumState(proxy): AxumState<DeviceKeyFaultProxyState>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());

    if method == axum::http::Method::POST && path_and_query.starts_with("/v1/keys/rotate") {
        proxy.rotate_attempts.fetch_add(1, Ordering::SeqCst);
    }

    if proxy.enabled.load(Ordering::SeqCst) && path_and_query.contains(&proxy.fail_path_contains) {
        return (
            proxy.fail_status,
            axum::Json(json!({
                "error": "injected_fault",
                "message": format!("injected {} for {}", proxy.fail_status.as_u16(), path_and_query)
            })),
        )
            .into_response();
    }

    let url = format!("{}{}", proxy.upstream, path_and_query);
    let mut out = proxy.client.request(method, url);
    for (name, val) in req.headers() {
        if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
            out = out.header(name, val);
        }
    }
    let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    if !body_bytes.is_empty() {
        out = out.body(body_bytes);
    }
    let upstream_resp = out.send().await.unwrap();
    let status = upstream_resp.status();
    let headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp.bytes().await.unwrap();
    let mut builder = Response::builder().status(status);
    for (name, val) in &headers {
        if name != axum::http::header::TRANSFER_ENCODING
            && name != axum::http::header::CONTENT_LENGTH
        {
            builder = builder.header(name, val);
        }
    }
    builder.body(Body::from(resp_bytes)).unwrap()
}

async fn spawn_fault_proxy(
    upstream: String,
    fail_path_contains: String,
    fail_status: AxumStatusCode,
    enabled: Arc<AtomicBool>,
    rotate_attempts: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let state = DeviceKeyFaultProxyState {
        upstream,
        client: Client::new(),
        fail_path_contains,
        fail_status,
        enabled,
        rotate_attempts,
    };
    let app = Router::new()
        .fallback(any(device_key_fault_proxy_handler))
        .with_state(state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn scenario_13_key_rotating_save_fails_closed_on_http_403_and_prunes_only_on_404() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s13");
    let bob_cfg = harness.work_dir.path().join("bob_s13");
    let charlie_cfg = harness.work_dir.path().join("charlie_s13");
    let dave_cfg = harness.work_dir.path().join("dave_s13");

    let alice_pass = "AliceS13Keystore!2026";
    let bob_pass = "BobS13Keystore!2026";
    let charlie_pass = "CharlieS13Keystore!2026";
    let dave_pass = "DaveS13Keystore!2026";

    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s13@veil.test",
            "AliceS13Pass!2026",
            "dev_alice_s13",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-s13@veil.test",
            "BobS13Pass!2026",
            "dev_bob_s13",
            bob_pass,
        )
        .await;
    let (charlie_id, _charlie_totp) = harness
        .provision_user(
            &charlie_cfg,
            "charlie-s13@veil.test",
            "CharlieS13Pass!2026",
            "dev_charlie_s13",
            charlie_pass,
        )
        .await;
    let (dave_id, dave_totp) = harness
        .provision_user(
            &dave_cfg,
            "dave-s13@veil.test",
            "DaveS13Pass!2026",
            "dev_dave_s13",
            dave_pass,
        )
        .await;

    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "admin")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &charlie_id, "viewer")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &dave_id, "editor")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Rotate_403_vs_404_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, initial_blob_id) = harness
        .upload_restricted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Secret.txt",
            "/Confidential/Secret.txt",
            b"Initial v1 content for 403/404 rotation test.",
        )
        .await;

    for target_user in [&bob_id, &charlie_id, &dave_id] {
        harness.advance_totp_window();
        let sc1 = harness.generate_totp_code(&alice_totp);
        let mut s1 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc1]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    "res_workspace_manifest",
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s1,
            )
            .await;

        harness.advance_totp_window();
        let sc2 = harness.generate_totp_code(&alice_totp);
        let mut s2 = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc2]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "share",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    &res_id,
                    "--recipient-user",
                    target_user,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut s2,
            )
            .await;
    }

    let shares_before = read_manifest_shares_for_resource(
        &harness,
        &alice_cfg,
        &ws_id,
        "dev_alice_s13",
        alice_pass,
        &alice_totp,
        &res_id,
    )
    .await;
    assert!(
        shares_before.contains(&bob_id)
            && shares_before.contains(&charlie_id)
            && shares_before.contains(&dave_id),
        "expected initial manifest shares to contain Bob, Charlie, and Dave, got: {shares_before:?}"
    );

    // Subcase A: Real RBAC HTTP 403 — Dave (`editor`, lacks `KeyShare`) attempts key-rotating save -> MUST fail closed with 403!
    let dave_state = harness.desktop_state(&dave_cfg);
    let dave_sess = harness
        .login_desktop(
            &dave_state,
            "dave-s13@veil.test",
            "DaveS13Pass!2026",
            &dave_totp,
        )
        .await;
    let dave_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _dave_ed_hook = dave_editor.attach_to_desktop_state(&dave_state);
    let dave_io = Arc::new(EditorIoService::new());
    let _dave_io_hook = dave_io.attach_to_desktop_state(&dave_state);

    let dave_open = dave_io
        .open_editable_document(
            &dave_state,
            &dave_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_dave_s13".to_owned()),
                passphrase: Some(SecretText::new(dave_pass)),
                expected_session_id: Some(dave_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = dave_editor
        .apply_edit(
            &dave_state,
            EditorApplyEditRequest {
                document_session_id: dave_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Dave unauthorized rotation attempt".to_owned(),
                },
            },
        )
        .unwrap();
    let dave_err = dave_io
        .save_document(
            &dave_state,
            &dave_editor,
            EditorSaveDocumentRequest {
                document_session_id: dave_open.document.document_session_id,
                passphrase: Some(SecretText::new(dave_pass)),
                device_id: Some("dev_dave_s13".to_owned()),
                expected_session_id: Some(dave_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(dave_err, DesktopError::Server { status: 403, .. }),
        "editor lacking KeyShare must fail closed with HTTP 403 on rotate_key, got: {dave_err:?}"
    );
    let _ = dave_io.close_document(
        &dave_state,
        &dave_editor,
        EditorIoCloseRequest {
            document_session_id: dave_open.document.document_session_id,
            close_document_session: true,
        },
    );

    // Subcase B: FaultProxy HTTP 403 on GET /v1/users/{alice_id}/device-keys for admin Bob ->
    // MUST abort BEFORE POST /v1/keys/rotate, preserving blob, key_version == 1, and ALL manifest shares!
    let fault_403_enabled = Arc::new(AtomicBool::new(true));
    let rotate_attempts_403 = Arc::new(AtomicUsize::new(0));
    let (proxy_403_url, _proxy_403_handle) = spawn_fault_proxy(
        harness.server_url.clone(),
        format!("/v1/users/{alice_id}/devices/public-keys"),
        AxumStatusCode::FORBIDDEN,
        Arc::clone(&fault_403_enabled),
        Arc::clone(&rotate_attempts_403),
    )
    .await;

    let bob_403_state = harness.desktop_state_with_server_url(&bob_cfg, &proxy_403_url);
    let bob_403_sess = harness
        .login_desktop(
            &bob_403_state,
            "bob-s13@veil.test",
            "BobS13Pass!2026",
            &bob_totp,
        )
        .await;
    let bob_403_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _bob_403_ed_hook = bob_403_editor.attach_to_desktop_state(&bob_403_state);
    let bob_403_io = Arc::new(EditorIoService::new());
    let _bob_403_io_hook = bob_403_io.attach_to_desktop_state(&bob_403_state);

    let bob_open = bob_403_io
        .open_editable_document(
            &bob_403_state,
            &bob_403_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s13".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_403_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_403_editor
        .apply_edit(
            &bob_403_state,
            EditorApplyEditRequest {
                document_session_id: bob_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob edit blocked by 403 device-keys lookup".to_owned(),
                },
            },
        )
        .unwrap();

    let bob_403_err = bob_403_io
        .save_document(
            &bob_403_state,
            &bob_403_editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_open.document.document_session_id,
                passphrase: Some(SecretText::new(bob_pass)),
                device_id: Some("dev_bob_s13".to_owned()),
                expected_session_id: Some(bob_403_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(bob_403_err, DesktopError::Server { status: 403, .. }),
        "HTTP 403 on collaborator device-key lookup MUST fail closed, got: {bob_403_err:?}"
    );
    assert_eq!(
        rotate_attempts_403.load(Ordering::SeqCst),
        0,
        "HTTP 403 MUST abort before calling POST /v1/keys/rotate"
    );

    // Verify manifest shares & original blob/key_version remain completely untouched!
    let shares_after_403 = read_manifest_shares_for_resource(
        &harness,
        &alice_cfg,
        &ws_id,
        "dev_alice_s13",
        alice_pass,
        &alice_totp,
        &res_id,
    )
    .await;
    assert_eq!(
        shares_after_403, shares_before,
        "HTTP 403 must NOT mutate manifest shares"
    );

    let alice_check_state = harness.desktop_state(&alice_cfg);
    let _alice_check_sess = harness
        .login_desktop(
            &alice_check_state,
            "alice-s13@veil.test",
            "AliceS13Pass!2026",
            &alice_totp,
        )
        .await;
    let alice_doc_still_v1 = alice_check_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some("dev_alice_s13".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(alice_doc_still_v1.key_version, 1);
    assert_eq!(alice_doc_still_v1.opaque_blob_id, initial_blob_id);
    let _ = alice_check_state.close_document_session(alice_doc_still_v1.document_session_id);

    // Subcase C: HTTP 404 on removed collaborator Charlie's device-key lookup ->
    // MUST cleanly prune ONLY Charlie while rotating v1 -> v2 for Alice, Bob, and Dave!
    let fault_404_enabled = Arc::new(AtomicBool::new(true));
    let rotate_attempts_404 = Arc::new(AtomicUsize::new(0));
    let (proxy_404_url, _proxy_404_handle) = spawn_fault_proxy(
        harness.server_url.clone(),
        format!("/v1/users/{charlie_id}/devices/public-keys"),
        AxumStatusCode::NOT_FOUND,
        Arc::clone(&fault_404_enabled),
        Arc::clone(&rotate_attempts_404),
    )
    .await;

    let bob_404_state = harness.desktop_state_with_server_url(&bob_cfg, &proxy_404_url);
    let bob_404_sess = harness
        .login_desktop(
            &bob_404_state,
            "bob-s13@veil.test",
            "BobS13Pass!2026",
            &bob_totp,
        )
        .await;
    let bob_404_editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _bob_404_ed_hook = bob_404_editor.attach_to_desktop_state(&bob_404_state);
    let bob_404_io = Arc::new(EditorIoService::new());
    let _bob_404_io_hook = bob_404_io.attach_to_desktop_state(&bob_404_state);

    let bob_404_open = bob_404_io
        .open_editable_document(
            &bob_404_state,
            &bob_404_editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some("dev_bob_s13".to_owned()),
                passphrase: Some(SecretText::new(bob_pass)),
                expected_session_id: Some(bob_404_sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_404_editor
        .apply_edit(
            &bob_404_state,
            EditorApplyEditRequest {
                document_session_id: bob_404_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Rotated v2 content after Charlie 404 prune".to_owned(),
                },
            },
        )
        .unwrap();

    let rot_res = bob_404_io
        .save_document(
            &bob_404_state,
            &bob_404_editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_404_open.document.document_session_id,
                passphrase: Some(SecretText::new(bob_pass)),
                device_id: Some("dev_bob_s13".to_owned()),
                expected_session_id: Some(bob_404_sess),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(rot_res.rotated);
    assert_eq!(rot_res.key_version, 2);
    assert_eq!(rot_res.stored_new_envelopes, 3); // Alice + Bob + Dave (Charlie pruned on 404)
    assert_eq!(rotate_attempts_404.load(Ordering::SeqCst), 1);

    let shares_after_404 = read_manifest_shares_for_resource(
        &harness,
        &alice_cfg,
        &ws_id,
        "dev_alice_s13",
        alice_pass,
        &alice_totp,
        &res_id,
    )
    .await;
    assert!(
        !shares_after_404.contains(&charlie_id),
        "404 collaborator Charlie MUST be pruned from manifest shares, got: {shares_after_404:?}"
    );
    assert!(
        shares_after_404.contains(&alice_id)
            && shares_after_404.contains(&bob_id)
            && shares_after_404.contains(&dave_id),
        "surviving collaborators Alice, Bob, and Dave MUST remain in manifest shares, got: {shares_after_404:?}"
    );
}

#[tokio::test]
async fn scenario_14_editor_io_open_enforces_mandatory_watermark_before_plaintext_transfer() {
    let harness = EditorIoHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s14");
    let alice_pass = "AliceS14Keystore!2026";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s14@veil.test",
            "AliceS14Pass!2026",
            "dev_alice_s14",
            alice_pass,
        )
        .await;

    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Watermark_EditorIo_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    // Install mandatory watermark ABAC policy rule (`watermark_required: true`, `access_mode: editable`).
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
                "watermark_label": "EDITOR-IO-STRICT",
                "max_session_ttl_secs": 120
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    let (res_a, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DocA.txt",
            "/Team/DocA.txt",
            b"Doc A verified editable content.",
        )
        .await;
    let (res_b, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "DocB.txt",
            "/Team/DocB.txt",
            b"Doc B blocked when /v1/auth/me returns 503.",
        )
        .await;

    let fail_auth_me = Arc::new(AtomicBool::new(false));
    let rotate_counter = Arc::new(AtomicUsize::new(0));
    let (proxy_url, _proxy_handle) = spawn_fault_proxy(
        harness.server_url.clone(),
        "/v1/auth/me".to_owned(),
        AxumStatusCode::SERVICE_UNAVAILABLE,
        Arc::clone(&fail_auth_me),
        Arc::clone(&rotate_counter),
    )
    .await;

    let state = harness.desktop_state_with_server_url(&alice_cfg, &proxy_url);
    let sess = harness
        .login_desktop(
            &state,
            "alice-s14@veil.test",
            "AliceS14Pass!2026",
            &alice_totp,
        )
        .await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let io = Arc::new(EditorIoService::new());
    let _io_hook = io.attach_to_desktop_state(&state);

    // 1. Healthy /v1/auth/me: open_editable_document succeeds and returns server-verified watermark_spec!
    let opened_a = io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_a,
                device_id: Some("dev_alice_s14".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let wm_a = opened_a
        .watermark_spec
        .as_ref()
        .expect("open_editable_document must return server-verified watermark_spec");
    assert!(wm_a.watermark_required);
    assert!(wm_a.server_verified);
    assert_eq!(
        wm_a.document_session_id,
        opened_a.document.document_session_id
    );
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(editor.active_session_count(), 1);
    assert_eq!(io.active_channel_count(), 1);

    // 2. Outage on GET /v1/auth/me (503) + cleared watermark cache: opening Doc B MUST fail closed
    //    BEFORE streaming plaintext, leave ZERO orphaned Doc B sessions/channels, and preserve Doc A!
    state.watermark_state().purge();
    fail_auth_me.store(true, Ordering::SeqCst);
    let err_b = io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: res_b,
                device_id: Some("dev_alice_s14".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                expected_session_id: Some(sess),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_b, DesktopError::Server { status: 503, .. }),
        "expected HTTP 503 fail-closed when mandatory watermark verification fails, got: {err_b:?}"
    );
    assert_eq!(
        state.open_document_session_count(),
        1,
        "failed Doc B open must not leak an orphaned document session and must preserve Doc A"
    );
    assert_eq!(editor.active_session_count(), 1);
    assert_eq!(io.active_channel_count(), 1);

    // 3. Re-enable /v1/auth/me, re-verify Doc A watermark, apply edit, then latch fail-closed
    //    via `report_watermark_fail_closed_inner`: BOTH `snapshot_plaintext_bytes` AND
    //    `save_document` MUST fail closed with `SecurityPolicyViolation` without mutating storage!
    fail_auth_me.store(false, Ordering::SeqCst);
    let _ = state
        .watermark_state()
        .build_document_watermark_spec(
            &state,
            GetDocumentWatermarkSpecRequest {
                document_session_id: opened_a.document.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();
    let edited_a = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: opened_a.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Tampered edit attempt.".to_owned(),
                },
            },
        )
        .unwrap();
    assert_eq!(edited_a.revision, 2);

    report_watermark_fail_closed_inner(
        &state,
        &state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: opened_a.document.document_session_id,
            reason: "runtime_overlay_tamper".to_owned(),
        },
    )
    .unwrap();

    assert!(matches!(
        editor.snapshot_plaintext_bytes(&state, opened_a.document.document_session_id),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    let save_err = io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened_a.document.document_session_id,
                expected_session_id: Some(sess),
                device_id: Some("dev_alice_s14".to_owned()),
                passphrase: Some(SecretText::new(alice_pass)),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(save_err, DesktopError::SecurityPolicyViolation(_)),
        "save_document MUST fail closed after watermark fail-closed latch, got: {save_err:?}"
    );
}

// Proxy that can hold GET /v1/auth/me on a Notify barrier and then either return 503
// or strip `server_time_utc` from the 200 JSON body to test both mid-flight fail_closed races.
#[derive(Clone)]
struct AuthMeRaceProxy {
    upstream: String,
    client: Client,
    mode: Arc<AtomicUsize>, // 0 = passthrough, 1 = hold+503, 2 = hold+strip server_time_utc
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

async fn handle_auth_me_race(
    AxumState(proxy): AxumState<AuthMeRaceProxy>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), ToString::to_string);
    let headers = req.headers().clone();
    let body_bytes = axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024)
        .await
        .unwrap();
    let mode = if pq == "/v1/auth/me" {
        proxy.mode.load(Ordering::SeqCst)
    } else {
        0
    };
    if mode == 1 {
        proxy.entered.notify_one();
        proxy.release.notified().await;
        return (AxumStatusCode::SERVICE_UNAVAILABLE, "injected 503").into_response();
    }
    if mode == 2 {
        proxy.entered.notify_one();
        proxy.release.notified().await;
    }
    let target = format!("{}{}", proxy.upstream, pq);
    let mut out = proxy.client.request(method, target).body(body_bytes);
    for (name, val) in &headers {
        if name != axum::http::header::HOST {
            out = out.header(name, val);
        }
    }
    let resp = out.send().await.unwrap();
    let status = resp.status();
    let mut resp_bytes = resp.bytes().await.unwrap().to_vec();
    if mode == 2
        && status.is_success()
        && let Ok(mut parsed) = serde_json::from_slice::<Value>(&resp_bytes)
        && let Some(obj) = parsed.as_object_mut()
    {
        obj.remove("server_time_utc");
        resp_bytes = serde_json::to_vec(&parsed).unwrap();
    }
    let mut builder = Response::builder().status(status);
    builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
    builder.body(Body::from(resp_bytes)).unwrap()
}

#[tokio::test]
async fn scenario_15_watermark_exact_access_expiry_and_midflight_fail_closed_fallback_race() {
    // Spawn a server whose access_token_ttl_secs (600) is shorter than capability_claim_ttl_secs (900)
    // so we can test the exact `state.now() == access_expires_at` boundary while the claim is still valid.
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
    config.access_token_ttl_secs = 600;
    config.refresh_token_ttl_secs = 7200;
    config.step_up_ttl_secs = 300;
    config.capability_claim_ttl_secs = 900;

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        key_vault,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();
    let router = build_router(app_state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let harness = EditorIoHarness {
        server_url: server_url.clone(),
        clock: clock.clone(),
        http: Client::builder().no_proxy().build().unwrap(),
        sync_root: TempDir::new().unwrap(),
        work_dir: TempDir::new().unwrap(),
        _server_handle: server_handle,
    };
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s15");
    let alice_pass = "AliceS15Keystore!2026";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s15@veil.test",
            "AliceS15Pass!2026",
            "dev_alice_s15",
            alice_pass,
        )
        .await;

    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Watermark_Boundary_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_opt, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Optional.txt",
            "/Team/Optional.txt",
            b"Optional watermark content.",
        )
        .await;

    let mode = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let proxy_state = AuthMeRaceProxy {
        upstream: harness.server_url.clone(),
        client: Client::builder().no_proxy().build().unwrap(),
        mode: Arc::clone(&mode),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };
    let proxy_router = Router::new()
        .fallback(any(handle_auth_me_race))
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let _proxy_handle = tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_router).await.unwrap();
    });

    // Part A: Mid-flight fail_closed latch during 503 offline fallback AND missing server_time_utc fallback.
    let state_opt = Arc::new(harness.desktop_state_with_server_url(&alice_cfg, &proxy_url));
    let _sess_opt = harness
        .login_desktop(
            &state_opt,
            "alice-s15@veil.test",
            "AliceS15Pass!2026",
            &alice_totp,
        )
        .await;
    let doc_503 = state_opt
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_opt.clone(),
            device_id: Some("dev_alice_s15".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(!doc_503.watermark_required);

    mode.store(1, Ordering::SeqCst);
    let st_clone = Arc::clone(&state_opt);
    let wm_task_503 = tokio::spawn(async move {
        st_clone
            .watermark_state()
            .build_document_watermark_spec(
                &st_clone,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_503.document_session_id,
                    force_refresh: true,
                },
            )
            .await
    });
    entered.notified().await;
    report_watermark_fail_closed_inner(
        &state_opt,
        &state_opt.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_503.document_session_id,
            reason: "midflight_503_tamper".to_owned(),
        },
    )
    .unwrap();
    release.notify_one();
    let res_503 = wm_task_503.await.unwrap();
    assert!(
        matches!(res_503, Err(DesktopError::SecurityPolicyViolation(_))),
        "mid-flight fail_closed MUST block 503 offline fallback, got: {res_503:?}"
    );

    // Now test missing `server_time_utc` fallback with mid-flight fail_closed latch.
    let doc_no_ts = state_opt
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_opt.clone(),
            device_id: Some("dev_alice_s15".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    mode.store(2, Ordering::SeqCst);
    let st_clone2 = Arc::clone(&state_opt);
    let wm_task_no_ts = tokio::spawn(async move {
        st_clone2
            .watermark_state()
            .build_document_watermark_spec(
                &st_clone2,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_no_ts.document_session_id,
                    force_refresh: true,
                },
            )
            .await
    });
    entered.notified().await;
    report_watermark_fail_closed_inner(
        &state_opt,
        &state_opt.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_no_ts.document_session_id,
            reason: "midflight_missing_ts_tamper".to_owned(),
        },
    )
    .unwrap();
    release.notify_one();
    let res_no_ts = wm_task_no_ts.await.unwrap();
    assert!(
        matches!(res_no_ts, Err(DesktopError::SecurityPolicyViolation(_))),
        "mid-flight fail_closed MUST block missing-server_time_utc fallback, got: {res_no_ts:?}"
    );

    // Part B: Exact `state.now() == access_expires_at` boundary on mandatory watermark cache & gate!
    mode.store(0, Ordering::SeqCst);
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
                "watermark_label": "EXACT-EXPIRY-CHECK",
                "max_session_ttl_secs": 900
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    let state_req = harness.desktop_state_with_server_url(&alice_cfg, &proxy_url);
    harness.advance_totp_window();
    let single_step_totp = harness.generate_totp_code(&alice_totp);
    let sess_dto = state_req
        .login(LoginRequest {
            email: "alice-s15@veil.test".to_owned(),
            password: SecretText::new("AliceS15Pass!2026"),
            totp_code: Some(SecretText::new(single_step_totp)),
        })
        .await
        .unwrap();
    let sess_req = sess_dto.session_id.unwrap();
    let doc_req = state_req
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_opt,
            device_id: Some("dev_alice_s15".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc_req.watermark_required);

    let wm_spec = state_req
        .watermark_state()
        .build_document_watermark_spec(
            &state_req,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_req.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert!(wm_spec.server_verified);

    // At `access_expires_at - 1s`, cached watermark verification still succeeds.
    harness.clock.advance_secs(599);
    state_req
        .watermark_state()
        .ensure_document_watermark_verified(
            &state_req,
            doc_req.document_session_id,
            Some(sess_req),
            false,
        )
        .unwrap();

    // Advance 1s to EXACT `state.now() == access_expires_at` while strictly before `claim_expires_at`!
    harness.clock.advance_secs(1);
    assert!(
        harness.clock.now() < doc_req.claim_expires_at,
        "claim must still be valid while access token is at exact expiration boundary"
    );

    // `ensure_document_watermark_verified` MUST reject immediately at exact `now >= session_expires_at`!
    let ensure_err = state_req
        .watermark_state()
        .ensure_document_watermark_verified(
            &state_req,
            doc_req.document_session_id,
            Some(sess_req),
            false,
        )
        .unwrap_err();
    assert!(
        matches!(
            ensure_err,
            DesktopError::SessionLocked(_) | DesktopError::SecurityPolicyViolation(_)
        ),
        "ensure_document_watermark_verified must fail closed at exact access_expires_at, got: {ensure_err:?}"
    );
    assert_eq!(
        state_req.open_document_session_count(),
        0,
        "expired access token must deterministically purge open documents from RAM"
    );

    // `build_document_watermark_spec(force_refresh: false)` MUST evict cache & fail closed (never cache hit!).
    let build_err = state_req
        .watermark_state()
        .build_document_watermark_spec(
            &state_req,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_req.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            build_err,
            DesktopError::Server {
                status: 401 | 403,
                ..
            } | DesktopError::SessionLocked(_)
                | DesktopError::NotAuthenticated(_)
                | DesktopError::SecurityPolicyViolation(_)
        ),
        "cached watermark spec must NOT return Ok at exact access_expires_at, got: {build_err:?}"
    );
}

#[tokio::test]
async fn scenario_16_watermark_exact_claim_expiry_before_access_expiry() {
    // Production TTL ordering: capability_claim_ttl_secs (300) < access_token_ttl_secs (900).
    // Advancing TestClock to exact `state.now() == claim_expires_at` (while Instant elapsed is ~ms)
    // MUST fail closed on BOTH `build_document_watermark_spec(force_refresh: false)` AND
    // `ensure_document_watermark_verified` without returning a cached `Ok(server_verified: true)`.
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
    config.access_token_ttl_secs = 900;
    config.refresh_token_ttl_secs = 7200;
    config.step_up_ttl_secs = 300;
    config.capability_claim_ttl_secs = 300;

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        key_vault,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();
    let router = build_router(app_state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let harness = EditorIoHarness {
        server_url,
        clock: clock.clone(),
        http: Client::builder().no_proxy().build().unwrap(),
        sync_root: TempDir::new().unwrap(),
        work_dir: TempDir::new().unwrap(),
        _server_handle: server_handle,
    };
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("alice_s16");
    let alice_pass = "AliceS16Keystore!2026";
    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-s16@veil.test",
            "AliceS16Pass!2026",
            "dev_alice_s16",
            alice_pass,
        )
        .await;

    let ws_id = format!("ws_{}", Uuid::new_v4());
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice_totp);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice_pass.to_owned()]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Claim_Expiry_WS",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await;

    let (res_id, _) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "ClaimBound.txt",
            "/Team/ClaimBound.txt",
            b"Exact claim_expires_at boundary content.",
        )
        .await;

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
                "watermark_label": "CLAIM-BOUNDARY",
                "max_session_ttl_secs": 300
            },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rule_resp.status(), StatusCode::CREATED);

    let state = harness.desktop_state(&alice_cfg);
    harness.advance_totp_window();
    let login_totp = harness.generate_totp_code(&alice_totp);
    let sess_dto = state
        .login(LoginRequest {
            email: "alice-s16@veil.test".to_owned(),
            password: SecretText::new("AliceS16Pass!2026"),
            totp_code: Some(SecretText::new(login_totp)),
        })
        .await
        .unwrap();
    let sess_id = sess_dto.session_id.unwrap();
    let access_expires_at = sess_dto.access_expires_at.unwrap();

    let doc_a = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some("dev_alice_s16".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let doc_b = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            device_id: Some("dev_alice_s16".to_owned()),
            passphrase: Some(SecretText::new(alice_pass)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(doc_a.watermark_required && doc_b.watermark_required);
    assert_eq!(doc_a.claim_expires_at, doc_b.claim_expires_at);
    assert!(
        doc_a.claim_expires_at < access_expires_at,
        "test requires claim_expires_at ({}) < access_expires_at ({})",
        doc_a.claim_expires_at,
        access_expires_at
    );

    for doc_id in [doc_a.document_session_id, doc_b.document_session_id] {
        let wm_spec = state
            .watermark_state()
            .build_document_watermark_spec(
                &state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_id,
                    force_refresh: false,
                },
            )
            .await
            .unwrap();
        assert!(wm_spec.server_verified);
    }

    // At `claim_expires_at - 1s`, both cached spec and gate still succeed.
    let secs_to_before_expiry = (doc_a.claim_expires_at - harness.clock.now()).num_seconds() - 1;
    assert!(secs_to_before_expiry > 0);
    harness.clock.advance_secs(secs_to_before_expiry);
    for doc_id in [doc_a.document_session_id, doc_b.document_session_id] {
        state
            .watermark_state()
            .ensure_document_watermark_verified(&state, doc_id, Some(sess_id), false)
            .unwrap();
        let still_valid_spec = state
            .watermark_state()
            .build_document_watermark_spec(
                &state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_id,
                    force_refresh: false,
                },
            )
            .await
            .unwrap();
        assert!(still_valid_spec.server_verified);
    }

    // Advance 1s to EXACT `state.now() == claim_expires_at` while access token is still valid!
    harness.clock.advance_secs(1);
    assert_eq!(harness.clock.now(), doc_a.claim_expires_at);
    assert!(harness.clock.now() < access_expires_at);

    // Order A (`doc_a`): `ensure_document_watermark_verified` FIRST, then `build_document_watermark_spec(force_refresh: false)`.
    let ensure_a_err = state
        .watermark_state()
        .ensure_document_watermark_verified(&state, doc_a.document_session_id, Some(sess_id), false)
        .unwrap_err();
    assert!(
        matches!(ensure_a_err, DesktopError::CapabilityDenied(_)),
        "ensure_document_watermark_verified must fail closed with CapabilityDenied at exact claim_expires_at, got: {ensure_a_err:?}"
    );
    let build_a_err = state
        .watermark_state()
        .build_document_watermark_spec(
            &state,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_a.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            build_a_err,
            DesktopError::CapabilityDenied(_) | DesktopError::DocumentSessionNotFound(_)
        ),
        "build_document_watermark_spec(force_refresh: false) must fail closed after claim_expires_at purge, got: {build_a_err:?}"
    );

    // Order B (`doc_b`): `build_document_watermark_spec(force_refresh: false)` FIRST while cache
    // and verified_documents entry are still hot — MUST evict & fail closed (never cache hit!),
    // leaving subsequent `ensure_document_watermark_verified` also failing closed.
    let build_b_err = state
        .watermark_state()
        .build_document_watermark_spec(
            &state,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_b.document_session_id,
                force_refresh: false,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(build_b_err, DesktopError::CapabilityDenied(_)),
        "cached build_document_watermark_spec(force_refresh: false) must fail closed with CapabilityDenied at exact claim_expires_at, got: {build_b_err:?}"
    );
    let ensure_b_err = state
        .watermark_state()
        .ensure_document_watermark_verified(&state, doc_b.document_session_id, Some(sess_id), false)
        .unwrap_err();
    assert!(
        matches!(
            ensure_b_err,
            DesktopError::CapabilityDenied(_)
                | DesktopError::SecurityPolicyViolation(_)
                | DesktopError::DocumentSessionNotFound(_)
        ),
        "post-eviction ensure_document_watermark_verified must fail closed at exact claim_expires_at, got: {ensure_b_err:?}"
    );
    assert_eq!(
        state.open_document_session_count(),
        0,
        "expired capability claims must deterministically purge both documents from RAM"
    );
}
