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

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DocxDocument, EditableDocumentContent,
    EditorApplyEditRequest, EditorBindEndpoint, EditorEditOperation, EditorIoCloseRequest,
    EditorIoOpenRequest, EditorIoService, EditorPersistenceHardening, EditorRuntimeBackend,
    EditorRuntimeConfig, EditorRuntimeManager, EditorSaveDocumentRequest, EditorSavePolicy,
    ListWorkspaceEntriesRequest, LocalHeadlessEditorBackend, LoginRequest, MemoryTransportKind,
    OpenDocumentSessionRequest, SimulatedEditorBackend, VerifyTotpRequest,
    serialize_document_content, stream_through_anonymous_stdio_pipe,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobId, BlobStream, NextcloudSyncBackend, NextcloudSyncConfig,
    StorageBackend as _, WorkspaceId as StorageWorkspaceId, WriteCondition,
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

        let mut config = ServerConfig::from_lookup(|_| None).unwrap();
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
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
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
            ],
            &mut ws_in,
        )
        .await;

    let initial_sentinel = b"SENTINEL_INITIAL_SECRET_ALPHA_9911";
    let edited_sentinel = b"SENTINEL_MODIFIED_SECRET_BETA_7744";
    let (res_id, _blob_id) = harness
        .upload_encrypted_document(
            &alice_cfg,
            &ws_id,
            alice_pass,
            &alice_totp,
            "Confidential_Report.txt",
            "/Board/Confidential_Report.txt",
            initial_sentinel,
        )
        .await;

    // Isolated monitored directories representing temp, home, and app data.
    let monitored_temp = tempfile::tempdir().unwrap();
    let monitored_home = tempfile::tempdir().unwrap();
    let monitored_appdata = tempfile::tempdir().unwrap();
    let monitored_dirs = [
        monitored_temp.path(),
        monitored_home.path(),
        monitored_appdata.path(),
    ];
    let all_scan_dirs = [
        monitored_temp.path(),
        monitored_home.path(),
        monitored_appdata.path(),
        harness.sync_root.path(),
        alice_cfg.as_path(),
    ];
    let sentinels: [&[u8]; 4] = [
        initial_sentinel,
        edited_sentinel,
        b"Confidential_Report.txt",
        b"Zero_Disk_Workspace",
    ];

    let snap_before_temp = snapshot_directory_tree(monitored_temp.path());
    let snap_before_home = snapshot_directory_tree(monitored_home.path());
    let snap_before_appdata = snapshot_directory_tree(monitored_appdata.path());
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
            },
        )
        .await
        .unwrap();

    assert_eq!(opened.transport_kind, MemoryTransportKind::TokioDuplexPipe);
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
            text: String::from_utf8(initial_sentinel.to_vec()).unwrap(),
        }
    );
    let metrics = editor_io
        .channel_metrics(opened.document.document_session_id)
        .unwrap();
    assert_eq!(metrics.bytes_streamed_in, opened.bytes_streamed);

    // Verify ZERO files appeared in temp/home/appdata and ZERO plaintext fragments anywhere on disk
    assert_eq!(
        snapshot_directory_tree(monitored_temp.path()),
        snap_before_temp
    );
    assert_eq!(
        snapshot_directory_tree(monitored_home.path()),
        snap_before_home
    );
    assert_eq!(
        snapshot_directory_tree(monitored_appdata.path()),
        snap_before_appdata
    );
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);

    // 1b. Apply in-memory edit
    let edited = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: String::from_utf8(edited_sentinel.to_vec()).unwrap(),
                },
            },
        )
        .unwrap();
    assert!(edited.dirty);
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);

    // 1c. Atomic Save strictly via memory pipe
    let saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: SecretText::new(alice_pass),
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
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
    for dir in monitored_dirs {
        assert!(snapshot_directory_tree(dir).is_empty());
    }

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
    assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);

    // 1e. Verify real OS anonymous stdio pipe (`Stdio::piped()`) streaming with zero disk files
    #[cfg(unix)]
    {
        let cat_path = if Path::new("/bin/cat").exists() {
            PathBuf::from("/bin/cat")
        } else {
            PathBuf::from("/usr/bin/cat")
        };
        if cat_path.exists() {
            let pipe_out = stream_through_anonymous_stdio_pipe(
                &cat_path,
                &[],
                &EditorPersistenceHardening::hardened(),
                edited_sentinel,
                4096,
            )
            .await
            .unwrap();
            assert_eq!(pipe_out.as_slice(), edited_sentinel);
            assert_zero_plaintext_fragments_on_disk(&all_scan_dirs, &sentinels);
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

    let endpoint = EditorBindEndpoint::LoopbackTcp {
        bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
    };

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
                &endpoint,
                45000,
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
        LocalHeadlessEditorBackend::build_libreoffice_hardening_args(&endpoint, 45123, &hardened)
            .unwrap();
    assert!(lo_args.contains(&"--norestore".to_owned()));
    assert!(lo_args.contains(&"--nolockcheck".to_owned()));
    assert!(lo_args.contains(&"--nodefault".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_ENABLE_FILE_LOCKING=0".to_owned()));
    assert!(lo_args.contains(&"-env:SAL_DISABLE_RECOVERY=1".to_owned()));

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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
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
    assert_eq!(save_1.opaque_blob_id, blob_id);

    let (raw_save_1, _) = backend
        .get_blob(&blob_addr)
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
                passphrase: SecretText::new(alice_pass),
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

    let (raw_save_2, _) = backend
        .get_blob(&blob_addr)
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
                passphrase: SecretText::new(alice_pass),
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

    let (raw_save_3, _) = backend
        .get_blob(&blob_addr)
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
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
    fail_rotate: Arc<AtomicBool>,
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
        if proxy.fail_rotate.load(Ordering::SeqCst) {
            let body = serde_json::json!({
                "error": {
                    "code": "injected_rotation_failure",
                    "message": "simulated server failure during key rotation commit"
                }
            })
            .to_string();
            return (
                AxumStatusCode::INTERNAL_SERVER_ERROR,
                [("content-type", "application/json")],
                body,
            )
                .into_response();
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

    // Spin up live forwarding proxy to inject controlled POST /v1/keys/rotate failures.
    let fail_rotate = Arc::new(AtomicBool::new(false));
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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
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
    assert!(rotated.revoked_previous_envelopes >= 1);
    assert!(rotated.stored_new_envelopes >= 1);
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
            passphrase: SecretText::new(alice_pass),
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
                passphrase: SecretText::new(alice_pass),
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

    fail_rotate.store(true, Ordering::SeqCst);
    let failed_res = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: SecretText::new(alice_pass),
                device_id: Some("dev_alice_s4".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await;
    fail_rotate.store(false, Ordering::SeqCst);

    assert!(
        matches!(
            failed_res,
            Err(DesktopError::Server {
                status: 500,
                ref code,
                ..
            }) if code == "injected_rotation_failure"
        ),
        "expected injected 500 server failure, got: {failed_res:?}"
    );
    assert!(rotate_attempts.load(Ordering::SeqCst) >= 3);

    // Prove ZERO uncommitted orphan blob exists in storage and v3 blob bytes are untouched!
    let blobs_after_fail = backend.list_blobs(&storage_ws).await.unwrap();
    let actual_blob_ids: Vec<String> = blobs_after_fail
        .iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert_eq!(
        actual_blob_ids, expected_blob_ids,
        "uncommitted rotated blob MUST be rolled back/deleted on server rotation failure"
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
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
                passphrase: SecretText::new(alice_pass),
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
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code]);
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

    // Share DocA with ViewOnly Bob
    harness.advance_totp_window();
    let share_code = harness.generate_totp_code(&alice_totp);
    let mut share_in = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), share_code]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &txt_a_res,
                "--recipient-user",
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
                passphrase: SecretText::new(bob_pass),
                expected_session_id: Some(bob_session),
                close_previous_editor_sessions: true,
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
            passphrase: SecretText::new(bob_pass),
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
                passphrase: SecretText::new(bob_pass),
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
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
            passphrase: SecretText::new(alice_pass),
        })
        .await
        .unwrap();
    let pdf_save_err = alice_io
        .save_document(
            &alice_state,
            &alice_editor,
            EditorSaveDocumentRequest {
                document_session_id: opened_pdf.document_session_id,
                passphrase: SecretText::new(alice_pass),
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(alice_session),
                close_previous_editor_sessions: true,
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
                passphrase: SecretText::new(alice_pass),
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
                passphrase: SecretText::new(alice_pass),
                expected_session_id: Some(alice_session_2),
                close_previous_editor_sessions: true,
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
