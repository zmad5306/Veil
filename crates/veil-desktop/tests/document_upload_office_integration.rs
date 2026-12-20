//! End-to-end integration tests for GitHub Story #176:
//! Native File Upload & Blank Office Document Creation in Veil Desktop.
//!
//! Verifies:
//! 1. Single & multi-file upload via `upload_workspace_files_from_paths_inner` (team-pool WKEK
//!    and restricted per-device modes), manifest indexing, decryption round-trip, and zero
//!    plaintext fragments on sync-root disk.
//! 2. Symlink (`#[cfg(unix)]`), directory/non-regular file, and oversized file rejection via
//!    single-handle no-follow I/O with sanitized basename-only `UploadFailureDto` (zero host
//!    path leakage across IPC).
//! 3. Duplicate, case-insensitive, same-batch, and file-prefix manifest collision rejection.
//! 4. Session continuity, locked vault, expired TOTP step-up, view-only workspace, and
//!    display-capture protection fail-closed enforcement (zero storage writes on denial).
//! 5. Confirmed 4xx server rejection rollback vs ambiguous 5xx / transport staged-blob
//!    preservation.
//! 6. Blank `.docx`, `.xlsx`, and `.pptx` creation via `create_office_document_inner` with
//!    case-insensitive extension normalization, manifest visibility, decryption round-trip,
//!    `parse_document_bytes` + `veil_lok_worker::validate_ooxml_archive` validation, and
//!    zero plaintext on disk.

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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::http::StatusCode as AxumStatusCode;
use axum::response::{IntoResponse as _, Response as AxumResponse};
use axum::routing::any;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore, run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    CreateOfficeDocumentRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DisplayProtectionConfig, DisplayProtectionEnforcement, DisplayProtectionManager,
    EditableDocumentContent, EditableDocumentFormat, ListWorkspaceEntriesRequest, LoginRequest,
    OfficeDocumentFormat, OpenDocumentSessionRequest, UnlockVaultRequest,
    UploadWorkspaceFilesRequest, VerifyTotpRequest, create_office_document_inner,
    parse_document_bytes, upload_workspace_files_from_paths_inner,
    upload_workspace_files_from_paths_with_limit_inner, upload_workspace_files_with_picker_inner,
    validate_embedded_security_configs,
};
use veil_lok_worker::{LokDocumentFormat, validate_ooxml_archive};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, InMemoryBlobStore,
    NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream,
    VersionToken, WorkspaceId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "veil-story-176-it-bootstrap-2026";

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    fail_if_match_with_conflict: AtomicBool,
    oversized_get_blob_bytes: AtomicUsize,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            fail_if_match_with_conflict: AtomicBool::new(false),
            oversized_get_blob_bytes: AtomicUsize::new(0),
        }
    }

    fn set_fail_if_match_with_conflict(&self, enabled: bool) {
        self.fail_if_match_with_conflict
            .store(enabled, Ordering::SeqCst);
    }

    fn set_oversized_get_blob_bytes(&self, bytes: usize) {
        self.oversized_get_blob_bytes.store(bytes, Ordering::SeqCst);
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn reset_counts(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
    }
}

impl<B: StorageBackend + Send + Sync> StorageBackend for SpyStorageBackend<B> {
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
        let oversized = self.oversized_get_blob_bytes.load(Ordering::SeqCst);
        if oversized > 0 {
            return Box::pin(async move {
                let real = self.inner.get_blob(address).await?;
                let mut meta = real.metadata;
                meta.size_bytes = u64::try_from(oversized).unwrap_or(u64::MAX);
                Ok(BlobObject::new(
                    meta,
                    BlobStream::from_bytes(vec![0u8; oversized]),
                ))
            });
        }
        self.inner.get_blob(address)
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        let call_num = self.put_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_if_match_with_conflict.load(Ordering::SeqCst)
            && (matches!(condition, WriteCondition::IfMatch(_)) || call_num >= 2)
        {
            let ws_id = address.workspace_id.as_str().to_owned();
            let blob_id = address.blob_id.as_str().to_owned();
            return Box::pin(async move {
                Err(StorageError::Conflict {
                    workspace_id: ws_id,
                    blob_id,
                    expected: Some("expected-v1".to_owned()),
                    actual: Some("concurrent-v2".to_owned()),
                })
            });
        }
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
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.inner.watch_sync_state(workspace_id)
    }
}

fn assert_zero_plaintext_fragments_on_disk(root: &Path, sentinels: &[&str]) {
    fn walk(dir: &Path, sentinels: &[&str]) {
        if !dir.exists() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, sentinels);
            } else {
                let bytes = fs::read(&path).unwrap();
                let lossy = String::from_utf8_lossy(&bytes);
                for sentinel in sentinels {
                    assert!(
                        !lossy.contains(sentinel),
                        "plaintext sentinel `{sentinel}` leaked to disk at {}",
                        path.display()
                    );
                }
            }
        }
    }
    walk(root, sentinels);
}

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct Story176Harness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    passphrases: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl Story176Harness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5c; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 30;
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
            "story176-it".to_owned(),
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

    async fn create_workspace(&self, cli_cfg: &Path, totp_secret: &str, name: &str) -> String {
        let passphrase = self
            .passphrases
            .lock()
            .unwrap()
            .get(cli_cfg)
            .cloned()
            .expect("provisioned passphrase for cli_cfg");
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([code, passphrase]);
        let out = self
            .run_cli(
                cli_cfg,
                &[
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut input,
            )
            .await;
        out["workspace_id"].as_str().unwrap().to_owned()
    }

    async fn seed_workspace_manifest(
        &self,
        cli_cfg: &Path,
        totp_secret: &str,
        passphrase: &str,
        workspace_id: &str,
    ) {
        let local_path = self.work_dir.path().join("seed_readme.md");
        fs::write(&local_path, b"# Workspace Seed\n").unwrap();
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), code]);
        let local_str = local_path.display().to_string();
        let _ = self
            .run_cli(
                cli_cfg,
                &[
                    "encrypt",
                    "--workspace-id",
                    workspace_id,
                    "--input",
                    &local_str,
                    "--virtual-path",
                    "/Readme.md",
                    "--mime-type",
                    "text/markdown",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut input,
            )
            .await;
    }

    fn build_desktop_state_with_url<B: StorageBackend + 'static>(
        &self,
        server_url: String,
        desktop_cfg: &Path,
        backend: Arc<B>,
    ) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url,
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
            .with_storage_backend(backend as Arc<dyn StorageBackend>),
        )
    }

    fn build_desktop_state<B: StorageBackend + 'static>(
        &self,
        desktop_cfg: &Path,
        backend: Arc<B>,
    ) -> Arc<DesktopAppState> {
        self.build_desktop_state_with_url(self.server_url.clone(), desktop_cfg, backend)
    }

    async fn login_and_unlock_vault(
        &self,
        state: &DesktopAppState,
        email: &str,
        password: &str,
        totp_secret: &str,
        device_id: &str,
        passphrase: &str,
    ) -> uuid::Uuid {
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let first = state
            .login(LoginRequest {
                email: email.to_owned(),
                password: SecretText::new(password.to_owned()),
                totp_code: None,
            })
            .await
            .unwrap();
        assert_eq!(
            first.status,
            veil_desktop::SessionLifecycleStatus::PendingTotp
        );
        let verified = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        let session_id = verified.session_id.unwrap();
        let unlocked = state
            .unlock_vault(UnlockVaultRequest {
                device_id: Some(device_id.to_owned()),
                passphrase: SecretText::new(passphrase.to_owned()),
            })
            .await
            .unwrap();
        assert!(unlocked.vault_unlocked);
        session_id
    }
}

#[tokio::test]
async fn upload_single_and_multi_file_happy_path_team_pool_and_restricted() {
    validate_embedded_security_configs().unwrap();

    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "upload-owner@veil.test";
    let owner_pw = "OwnerStrongPassword!176";
    let owner_pass = "owner-vault-pass-176";
    let device_id = "dev_owner_176";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Upload Room")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // Prepare host source files outside the sync root.
    let src_dir = tempfile::tempdir().unwrap();
    let sentinel_single = "SINGLE_UPLOAD_SECRET_SENTINEL_176";
    let sentinel_multi_a = "MULTI_UPLOAD_PDF_SENTINEL_176";
    let sentinel_restricted = "RESTRICTED_UPLOAD_SECRET_176";

    let f_single = src_dir.path().join("Summary.txt");
    fs::write(&f_single, sentinel_single.as_bytes()).unwrap();

    let f_pdf = src_dir.path().join("Brief.pdf");
    let pdf_bytes = format!("%PDF-1.7\n% {sentinel_multi_a}\n%%EOF\n");
    fs::write(&f_pdf, pdf_bytes.as_bytes()).unwrap();

    let f_empty = src_dir.path().join("Empty.csv");
    fs::write(&f_empty, b"").unwrap();

    let f_restricted = src_dir.path().join("Restricted.txt");
    fs::write(&f_restricted, sentinel_restricted.as_bytes()).unwrap();

    // 1. Empty selection behaves cleanly as cancelled no-op with zero storage writes.
    spy.reset_counts();
    let cancelled = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        Vec::new(),
    )
    .await
    .unwrap();
    assert!(cancelled.cancelled);
    assert_eq!(cancelled.uploaded.len(), 0);
    assert_eq!(cancelled.failed.len(), 0);
    assert_eq!(spy.put_count(), 0);

    // 2. Single-file upload into workspace root (team-pool WKEK mode).
    let single_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f_single],
    )
    .await
    .unwrap();
    assert!(!single_res.cancelled);
    assert_eq!(single_res.failed.len(), 0);
    assert_eq!(single_res.uploaded.len(), 1);
    let up_single = &single_res.uploaded[0];
    assert_eq!(up_single.virtual_path, "/Summary.txt");
    assert_eq!(up_single.filename, "Summary.txt");
    assert_eq!(up_single.mime_type, "text/plain");
    assert_eq!(up_single.plaintext_bytes, sentinel_single.len() as u64);
    assert!(up_single.ciphertext_bytes > up_single.plaintext_bytes);
    assert_eq!(
        up_single.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert!(up_single.wk_version.is_some());

    // 3. Multi-file upload into subfolder `/Reports/Q4` (PDF + 0-byte CSV).
    let multi_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Reports/Q4".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f_pdf, f_empty],
    )
    .await
    .unwrap();
    assert!(!multi_res.cancelled);
    assert_eq!(multi_res.failed.len(), 0);
    assert_eq!(multi_res.uploaded.len(), 2);
    assert_eq!(multi_res.uploaded[0].virtual_path, "/Reports/Q4/Brief.pdf");
    assert_eq!(multi_res.uploaded[0].mime_type, "application/pdf");
    assert_eq!(multi_res.uploaded[1].virtual_path, "/Reports/Q4/Empty.csv");
    assert_eq!(multi_res.uploaded[1].mime_type, "text/csv");
    assert_eq!(multi_res.uploaded[1].plaintext_bytes, 0);

    // 4. Restricted per-device envelope upload (`restricted: true`).
    let restricted_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
        vec![f_restricted],
    )
    .await
    .unwrap();
    assert_eq!(restricted_res.uploaded.len(), 1);
    assert_eq!(
        restricted_res.uploaded[0].key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );

    // 5. Verify manifest visibility + decryption round-trip for every uploaded file.
    let entries = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(device_id.to_owned()),
            passphrase: None,
        })
        .await
        .unwrap();
    for expected_path in [
        "/Summary.txt",
        "/Reports/Q4/Brief.pdf",
        "/Reports/Q4/Empty.csv",
        "/Restricted.txt",
    ] {
        assert!(
            entries
                .entries
                .iter()
                .any(|e| e.virtual_path == expected_path),
            "manifest should list {expected_path}"
        );
    }

    for (res_id, expected_bytes) in [
        (&up_single.resource_id, sentinel_single.as_bytes()),
        (&multi_res.uploaded[0].resource_id, pdf_bytes.as_bytes()),
        (&multi_res.uploaded[1].resource_id, b"".as_slice()),
        (
            &restricted_res.uploaded[0].resource_id,
            sentinel_restricted.as_bytes(),
        ),
    ] {
        let opened = state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(device_id.to_owned()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        let (_, decrypted) = state
            .with_active_document_plaintext(
                opened.document_session_id,
                Some(session_id),
                |_sid, _dto, bytes| Ok(bytes.to_vec()),
            )
            .unwrap();
        assert_eq!(decrypted, expected_bytes);
    }

    // 6. Zero plaintext fragments anywhere on blind sync-root disk.
    assert_zero_plaintext_fragments_on_disk(
        harness.sync_root.path(),
        &[
            sentinel_single,
            sentinel_multi_a,
            sentinel_restricted,
            "Summary.txt",
            "Brief.pdf",
            "Restricted.txt",
        ],
    );
}

#[tokio::test]
async fn upload_rejects_symlinks_directories_oversized_and_duplicates_without_leaking_host_paths() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "edge-owner@veil.test";
    let owner_pw = "OwnerStrongPassword!176";
    let owner_pass = "owner-vault-pass-176";
    let device_id = "dev_edge_176";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Edge Room")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    let src_root = tempfile::tempdir().unwrap();
    let secret_dir = src_root.path().join("TopSecretHostClientFolder");
    fs::create_dir_all(&secret_dir).unwrap();

    let valid_file = secret_dir.join("Approved.txt");
    fs::write(&valid_file, b"approved payload").unwrap();

    let exact_limit_file = secret_dir.join("Exact512.bin");
    fs::write(&exact_limit_file, vec![0x33u8; 512]).unwrap();

    let oversized_file = secret_dir.join("TooBig.bin");
    fs::write(&oversized_file, vec![0x44u8; 1024]).unwrap();

    let nested_dir = secret_dir.join("NestedFolder");
    fs::create_dir_all(&nested_dir).unwrap();

    #[cfg(unix)]
    let batch = {
        let symlink_file = secret_dir.join("SneakyLink.txt");
        std::os::unix::fs::symlink(&valid_file, &symlink_file).unwrap();
        vec![
            valid_file,
            exact_limit_file,
            oversized_file,
            nested_dir,
            symlink_file,
        ]
    };

    #[cfg(not(unix))]
    let batch = vec![valid_file, exact_limit_file, oversized_file, nested_dir];

    spy.reset_counts();
    let res = upload_workspace_files_from_paths_with_limit_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Docs".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        batch,
        512,
    )
    .await
    .unwrap();

    assert_eq!(res.uploaded.len(), 2);
    assert_eq!(res.uploaded[0].filename, "Approved.txt");
    assert_eq!(res.uploaded[1].filename, "Exact512.bin");

    // 2 puts per valid file (1 .vblob + 1 manifest update) = 4 total; 0 puts for rejected files!
    assert_eq!(spy.put_count(), 4);

    let failed_codes: Vec<(&str, &str)> = res
        .failed
        .iter()
        .map(|f| (f.filename.as_str(), f.code.as_str()))
        .collect();
    assert!(failed_codes.contains(&("TooBig.bin", "file_too_large")));
    assert!(failed_codes.contains(&("NestedFolder", "unsupported_file_type")));
    #[cfg(unix)]
    assert!(failed_codes.contains(&("SneakyLink.txt", "unsupported_file_type")));

    // Verify ZERO host path leakage anywhere in serialized IPC JSON.
    let serialized = serde_json::to_string(&res).unwrap();
    assert!(
        !serialized.contains("TopSecretHostClientFolder"),
        "host directory name leaked in UploadFilesResultDto JSON: {serialized}"
    );
    assert!(
        !serialized.contains(&src_root.path().display().to_string()),
        "tempdir host path leaked in UploadFilesResultDto JSON: {serialized}"
    );

    // Case-insensitive duplicate rejection (existing `/Docs/Approved.txt` vs `approved.txt`),
    // plus same-batch case-insensitive duplicate (`Batch.txt` + `batch.txt`), plus file-prefix
    // collision (`/Docs/Approved.txt/Child.txt`).
    let dup_existing = secret_dir.join("approved.txt");
    fs::write(&dup_existing, b"dup").unwrap();
    let first_dir = secret_dir.join("sub_a");
    let second_dir = secret_dir.join("sub_b");
    fs::create_dir_all(&first_dir).unwrap();
    fs::create_dir_all(&second_dir).unwrap();
    let first_file = first_dir.join("Batch.txt");
    let second_file = second_dir.join("batch.txt");
    fs::write(&first_file, b"first").unwrap();
    fs::write(&second_file, b"second").unwrap();

    spy.reset_counts();
    let dup_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Docs".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![dup_existing, first_file, second_file],
    )
    .await
    .unwrap();
    assert_eq!(dup_res.uploaded.len(), 1);
    assert_eq!(dup_res.uploaded[0].filename, "Batch.txt");
    assert_eq!(dup_res.failed.len(), 2);
    assert!(dup_res.failed.iter().all(|f| f.code == "duplicate_path"));
    assert_eq!(spy.put_count(), 2);

    // File-prefix collision: uploading into `/Docs/Approved.txt` folder fails closed.
    let prefix_child = secret_dir.join("Child.txt");
    fs::write(&prefix_child, b"child").unwrap();
    spy.reset_counts();
    let prefix_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id,
            folder_path: "/Docs/Approved.txt".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![prefix_child],
    )
    .await
    .unwrap();
    assert_eq!(prefix_res.uploaded.len(), 0);
    assert_eq!(prefix_res.failed.len(), 1);
    assert_eq!(prefix_res.failed[0].code, "duplicate_path");
    assert_eq!(spy.put_count(), 0);
}

#[tokio::test]
async fn security_gates_enforce_vault_step_up_session_continuity_view_only_and_display_protection()
{
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "gate-owner@veil.test";
    let owner_pw = "OwnerStrongPassword!176";
    let owner_pass = "owner-vault-pass-176";
    let owner_dev = "dev_gate_owner";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            owner_dev,
            owner_pass,
        )
        .await;

    let reader_cfg = tempfile::tempdir().unwrap();
    let reader_email = "gate-reader@veil.test";
    let reader_pw = "ReaderStrongPassword!176";
    let reader_pass = "reader-vault-pass-176";
    let reader_dev = "dev_gate_reader";
    let (reader_uid, reader_totp) = harness
        .provision_user(
            reader_cfg.path(),
            reader_email,
            reader_pw,
            reader_dev,
            reader_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Gate Room")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &reader_uid, "viewer")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let src_dir = tempfile::tempdir().unwrap();
    let sample_file = src_dir.path().join("GateTest.txt");
    fs::write(&sample_file, b"gate payload").unwrap();

    // 1. Locked vault -> VaultLocked, zero storage puts.
    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let owner_state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));

    harness.advance_totp_window();
    let code = harness.generate_totp_code(&owner_totp);
    owner_state
        .login(LoginRequest {
            email: owner_email.to_owned(),
            password: SecretText::new(owner_pw.to_owned()),
            totp_code: None,
        })
        .await
        .unwrap();
    let verified = owner_state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(code),
        })
        .await
        .unwrap();
    let session_id = verified.session_id.unwrap();

    spy.reset_counts();
    let vault_err = upload_workspace_files_from_paths_inner(
        &owner_state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(owner_dev.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![sample_file.clone()],
    )
    .await
    .unwrap_err();
    assert!(matches!(vault_err, DesktopError::VaultLocked(_)));
    assert_eq!(spy.put_count(), 0);

    // Unlock vault for subsequent tests.
    owner_state
        .unlock_vault(UnlockVaultRequest {
            device_id: Some(owner_dev.to_owned()),
            passphrase: SecretText::new(owner_pass.to_owned()),
        })
        .await
        .unwrap();

    // 2. Wrong expected_session_id -> SessionLocked, zero storage puts.
    let wrong_sid_err = create_office_document_inner(
        &owner_state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Blocked".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(owner_dev.to_owned()),
            expected_session_id: Some(uuid::Uuid::new_v4()),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(wrong_sid_err, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);

    // 3. Expired TOTP step-up (advance > 300s while 3600s access token stays valid) -> TotpRequired.
    harness.clock.advance_secs(305);
    let step_up_err = upload_workspace_files_from_paths_inner(
        &owner_state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(owner_dev.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![sample_file.clone()],
    )
    .await
    .unwrap_err();
    assert!(matches!(step_up_err, DesktopError::TotpRequired(_)));
    assert_eq!(spy.put_count(), 0);

    // Re-verify TOTP so step-up is fresh again, then test DisplayProtection trip.
    harness.advance_totp_window();
    let fresh_code = harness.generate_totp_code(&owner_totp);
    owner_state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(fresh_code),
        })
        .await
        .unwrap();

    let strict_dp = Arc::new(
        DisplayProtectionManager::new(DisplayProtectionConfig {
            enforcement: DisplayProtectionEnforcement::StrictFailClosed,
            ..DisplayProtectionConfig::default()
        })
        .unwrap(),
    );
    let _ = strict_dp
        .record_verification_failure("main", "window_created", "simulated display capture loss")
        .unwrap();
    owner_state.attach_display_protection(strict_dp);
    let dp_err = create_office_document_inner(
        &owner_state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "BlockedByDP".to_owned(),
            format: OfficeDocumentFormat::Xlsx,
            passphrase: None,
            device_id: Some(owner_dev.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(dp_err, DesktopError::SecurityPolicyViolation(_)));
    assert_eq!(spy.put_count(), 0);

    // 4. Locked session -> SessionLocked.
    let _ = owner_state.lock_session();
    let locked_err = upload_workspace_files_from_paths_inner(
        &owner_state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(owner_dev.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![sample_file.clone()],
    )
    .await
    .unwrap_err();
    assert!(matches!(
        locked_err,
        DesktopError::SessionLocked(_) | DesktopError::SecurityPolicyViolation(_)
    ));

    // 5. View-only collaborator (`viewer` role) -> CapabilityDenied, zero storage puts.
    let reader_nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let reader_spy = Arc::new(SpyStorageBackend::wrap(reader_nc));
    let reader_state = harness.build_desktop_state(reader_cfg.path(), Arc::clone(&reader_spy));
    let reader_session_id = harness
        .login_and_unlock_vault(
            &reader_state,
            reader_email,
            reader_pw,
            &reader_totp,
            reader_dev,
            reader_pass,
        )
        .await;

    reader_spy.reset_counts();
    let cap_err = create_office_document_inner(
        &reader_state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id,
            folder_path: "/".to_owned(),
            title: "ViewerDenied".to_owned(),
            format: OfficeDocumentFormat::Pptx,
            passphrase: None,
            device_id: Some(reader_dev.to_owned()),
            expected_session_id: Some(reader_session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(cap_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(reader_spy.put_count(), 0);
}

#[tokio::test]
async fn confirmed_4xx_rolls_back_staged_blob_while_ambiguous_5xx_and_transport_preserve_it() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "rollback-owner@veil.test";
    let owner_pw = "OwnerStrongPassword!176";
    let owner_pass = "owner-vault-pass-176";
    let device_id = "dev_rollback_176";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Rollback Room")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    // Copy seeded manifest into an InMemoryBlobStore wrapped by SpyStorageBackend so we can
    // inspect exact blob counts deterministically without filesystem artifacts.
    let nc_src = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let storage_ws_id = WorkspaceId::new(&ws_id).unwrap();
    nc_src.mount_workspace(&storage_ws_id).await.unwrap();
    let mem_store = InMemoryBlobStore::new();
    mem_store.mount_workspace(&storage_ws_id).await.unwrap();
    for meta in nc_src.list_blobs(&storage_ws_id).await.unwrap() {
        let addr = BlobAddress::new(storage_ws_id.clone(), meta.id);
        let (bytes, _) = nc_src
            .get_blob(&addr)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        mem_store
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(bytes),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();
    }
    let initial_blob_count = mem_store.list_blobs(&storage_ws_id).await.unwrap().len();
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // Fault-injection reverse proxy in front of real `veil-server`:
    //   0 = passthrough
    //   1 = confirmed HTTP 403 rejection on envelope creation
    //   2 = ambiguous HTTP 503 failure on envelope creation
    let fault_mode = Arc::new(AtomicU8::new(0));
    let upstream = harness.server_url.clone();
    let proxy_client = Client::new();
    let proxy_mode = Arc::clone(&fault_mode);

    let proxy_router = axum::Router::new().fallback(any(move |req: AxumRequest| {
        let upstream = upstream.clone();
        let client = proxy_client.clone();
        let mode = Arc::clone(&proxy_mode);
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", axum::http::uri::PathAndQuery::as_str)
                .to_owned();
            let is_create_envelope = method == axum::http::Method::POST
                && path_and_query.contains("/resources/")
                && (path_and_query.ends_with("/envelopes")
                    || path_and_query.ends_with("/workspace-wrapped"));

            if is_create_envelope {
                match mode.load(Ordering::SeqCst) {
                    1 => {
                        return (
                            AxumStatusCode::FORBIDDEN,
                            axum::Json(json!({
                                "code": "POLICY_DENIED",
                                "message": "confirmed 403 rejection for rollback test"
                            })),
                        )
                            .into_response();
                    }
                    2 => {
                        return (
                            AxumStatusCode::SERVICE_UNAVAILABLE,
                            axum::Json(json!({
                                "code": "TEMPORARILY_UNAVAILABLE",
                                "message": "ambiguous 503 failure for rollback test"
                            })),
                        )
                            .into_response();
                    }
                    3 => {
                        return (
                            AxumStatusCode::REQUEST_TIMEOUT,
                            axum::Json(json!({
                                "code": "REQUEST_TIMEOUT",
                                "message": "ambiguous 408 request timeout for rollback test"
                            })),
                        )
                            .into_response();
                    }
                    _ => {}
                }
            }

            let target_url = format!("{upstream}{path_and_query}");
            let mut builder = client.request(method, target_url);
            for (name, val) in req.headers() {
                if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
                    builder = builder.header(name, val);
                }
            }
            let body_bytes = axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024)
                .await
                .unwrap();
            let upstream_resp = builder.body(body_bytes).send().await.unwrap();
            let status = upstream_resp.status();
            let headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();

            let mut out = AxumResponse::builder()
                .status(status)
                .header(axum::http::header::CONNECTION, "close");
            for (name, val) in &headers {
                if name != axum::http::header::TRANSFER_ENCODING
                    && name != axum::http::header::CONTENT_LENGTH
                    && name != axum::http::header::CONNECTION
                {
                    out = out.header(name, val);
                }
            }
            out.body(Body::from(resp_bytes)).unwrap()
        }
    }));

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let state = harness.build_desktop_state_with_url(
        format!("http://{proxy_addr}"),
        owner_cfg.path(),
        Arc::clone(&spy),
    );
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // Case 1: Confirmed 4xx server rejection -> staged `.vblob` MUST be rolled back.
    fault_mode.store(1, Ordering::SeqCst);
    spy.reset_counts();
    let err_403 = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Rollback403".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_403, DesktopError::Server { status: 403, .. }));
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        1,
        "4xx rejection must delete staged blob"
    );
    assert_eq!(
        spy.list_blobs(&storage_ws_id).await.unwrap().len(),
        initial_blob_count,
        "no orphan blob may remain after confirmed 4xx rollback"
    );

    // Case 2: Ambiguous 5xx server failure -> staged `.vblob` MUST be preserved.
    fault_mode.store(2, Ordering::SeqCst);
    spy.reset_counts();
    let err_503 = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Preserve503".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_503, DesktopError::Server { status: 503, .. }));
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        0,
        "ambiguous 5xx failure must NOT delete staged blob"
    );
    assert_eq!(
        spy.list_blobs(&storage_ws_id).await.unwrap().len(),
        initial_blob_count + 1,
        "staged blob must remain preserved after ambiguous 5xx"
    );

    // Case 2b: Ambiguous HTTP 408 Request Timeout -> staged `.vblob` MUST be preserved.
    fault_mode.store(3, Ordering::SeqCst);
    let before_408_blobs = spy.list_blobs(&storage_ws_id).await.unwrap().len();
    spy.reset_counts();
    let err_408 = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Preserve408".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_408, DesktopError::Server { status: 408, .. }));
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        0,
        "ambiguous HTTP 408 Request Timeout must NOT delete staged blob"
    );
    assert_eq!(
        spy.list_blobs(&storage_ws_id).await.unwrap().len(),
        before_408_blobs + 1,
        "staged blob must remain preserved after HTTP 408"
    );

    // Case 2c: Post-registration manifest commit failure (`StorageError::Conflict`) AFTER
    // `veil-server` registration succeeds -> staged `.vblob` MUST be preserved (`deletes == 0`)
    // so `veil-server` never holds a dangling reference to a deleted blob.
    fault_mode.store(0, Ordering::SeqCst);
    spy.set_fail_if_match_with_conflict(true);
    let before_manifest_fail_blobs = spy.list_blobs(&storage_ws_id).await.unwrap().len();
    spy.reset_counts();
    let err_manifest_conflict = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "PreservePostRegManifestFail".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    spy.set_fail_if_match_with_conflict(false);
    assert!(
        matches!(
            err_manifest_conflict,
            DesktopError::Storage(StorageError::Conflict { .. }) | DesktopError::Conflict(_)
        ),
        "expected manifest conflict error, got {err_manifest_conflict:?}"
    );
    assert!(
        spy.put_count() >= 2,
        "expected staged blob put plus manifest IfMatch retry puts"
    );
    assert_eq!(
        spy.delete_count(),
        0,
        "post-registration manifest failure must NOT delete staged blob"
    );
    assert_eq!(
        spy.list_blobs(&storage_ws_id).await.unwrap().len(),
        before_manifest_fail_blobs + 1,
        "staged blob must remain preserved after post-registration manifest conflict"
    );

    // Case 3: Ambiguous TCP transport drop on envelope registration -> staged `.vblob` MUST be preserved.
    // Spawn a minimal raw TCP forwarder that forwards retrieve requests to `proxy_addr` (mode 0)
    // and abruptly closes the socket without replying on envelope POST requests.
    fault_mode.store(0, Ordering::SeqCst);
    let drop_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let drop_addr = drop_listener.local_addr().unwrap();
    let _drop_handle = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = drop_listener.accept().await {
            tokio::spawn(async move {
                let mut peek_buf = vec![0u8; 4096];
                let Ok(n) = client_sock.read(&mut peek_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(&peek_buf[..n]);
                if head.starts_with("POST ")
                    && head.contains("/resources/")
                    && (head.contains("/envelopes ") || head.contains("/workspace-wrapped "))
                {
                    // Abruptly close socket to trigger an ambiguous transport error!
                    drop(client_sock);
                    return;
                }
                let Ok(mut upstream_sock) = tokio::net::TcpStream::connect(proxy_addr).await else {
                    return;
                };
                let _ = upstream_sock.write_all(&peek_buf[..n]).await;
                let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream_sock).await;
            });
        }
    });

    let transport_state = harness.build_desktop_state_with_url(
        format!("http://{drop_addr}"),
        owner_cfg.path(),
        Arc::clone(&spy),
    );
    let transport_sid = harness
        .login_and_unlock_vault(
            &transport_state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    let before_transport_blobs = spy.list_blobs(&storage_ws_id).await.unwrap().len();
    spy.reset_counts();
    let err_transport = create_office_document_inner(
        &transport_state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id,
            folder_path: "/".to_owned(),
            title: "PreserveTransportDrop".to_owned(),
            format: OfficeDocumentFormat::Xlsx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(transport_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_transport, DesktopError::Transport(_)),
        "expected Transport error, got {err_transport:?}"
    );
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        0,
        "ambiguous transport drop must NOT delete staged blob"
    );
    assert_eq!(
        spy.list_blobs(&storage_ws_id).await.unwrap().len(),
        before_transport_blobs + 1
    );
}

#[tokio::test]
async fn create_office_document_round_trips_docx_xlsx_pptx_and_validates_ooxml_archives() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "office-owner@veil.test";
    let owner_pw = "OwnerStrongPassword!176";
    let owner_pass = "owner-vault-pass-176";
    let device_id = "dev_office_176";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Office Room")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // 1. Blank Word Document (.docx) without extension in root folder.
    let docx = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Quarterly Memo".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(docx.filename, "Quarterly Memo.docx");
    assert_eq!(docx.virtual_path, "/Quarterly Memo.docx");
    assert_eq!(docx.mime_type, OfficeDocumentFormat::Docx.mime_type());
    assert!(docx.ciphertext_bytes > 0);
    assert_eq!(docx.key_wrapping_mode.as_deref(), Some("workspace_wrapped"));

    // 2. Blank Spreadsheet (.xlsx) with uppercase extension in `/Finance` subfolder.
    let xlsx = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Finance".to_owned(),
            title: "Budget Model.XLSX".to_owned(),
            format: OfficeDocumentFormat::Xlsx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(xlsx.filename, "Budget Model.xlsx");
    assert_eq!(xlsx.virtual_path, "/Finance/Budget Model.xlsx");
    assert_eq!(xlsx.mime_type, OfficeDocumentFormat::Xlsx.mime_type());

    // 3. Blank Presentation (.pptx) with explicit extension in `/Executive/Q4`.
    let pptx = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Executive/Q4".to_owned(),
            title: "Board Deck.pptx".to_owned(),
            format: OfficeDocumentFormat::Pptx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(pptx.filename, "Board Deck.pptx");
    assert_eq!(pptx.virtual_path, "/Executive/Q4/Board Deck.pptx");
    assert_eq!(pptx.mime_type, OfficeDocumentFormat::Pptx.mime_type());

    // 3b. Multi-byte UTF-8 Office title ("Étude") without extension -> must NOT panic on char boundary.
    let etude = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Étude".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(etude.filename, "Étude.docx");
    assert_eq!(etude.virtual_path, "/Étude.docx");
    assert_eq!(etude.mime_type, OfficeDocumentFormat::Docx.mime_type());

    // 4. Duplicate & empty-stem rejections fail closed.
    let dup_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "quarterly memo".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(dup_err, DesktopError::Conflict(_)));

    let empty_stem_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: ".docx".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(empty_stem_err, DesktopError::InvalidInput(_)));

    // 5. Verify all created documents appear in decrypted workspace manifest.
    let entries = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(device_id.to_owned()),
            passphrase: None,
        })
        .await
        .unwrap();
    for expected in [
        "/Quarterly Memo.docx",
        "/Finance/Budget Model.xlsx",
        "/Executive/Q4/Board Deck.pptx",
        "/Étude.docx",
    ] {
        assert!(
            entries.entries.iter().any(|e| e.virtual_path == expected),
            "manifest should contain {expected}"
        );
    }

    // 6. Decrypt each created document and verify both `validate_ooxml_archive` and
    //    `parse_document_bytes` round-trip cleanly.
    for (res_id, edit_fmt, lok_fmt) in [
        (
            &docx.resource_id,
            EditableDocumentFormat::Docx,
            LokDocumentFormat::Docx,
        ),
        (
            &etude.resource_id,
            EditableDocumentFormat::Docx,
            LokDocumentFormat::Docx,
        ),
        (
            &xlsx.resource_id,
            EditableDocumentFormat::Xlsx,
            LokDocumentFormat::Xlsx,
        ),
        (
            &pptx.resource_id,
            EditableDocumentFormat::Pptx,
            LokDocumentFormat::Pptx,
        ),
    ] {
        let opened = state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(device_id.to_owned()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        let (_, raw_bytes) = state
            .with_active_document_plaintext(
                opened.document_session_id,
                Some(session_id),
                |_sid, _dto, bytes| Ok(bytes.to_vec()),
            )
            .unwrap();

        validate_ooxml_archive(lok_fmt, &raw_bytes).unwrap();
        let parsed = parse_document_bytes(edit_fmt, &raw_bytes).unwrap();
        match (edit_fmt, &parsed) {
            (EditableDocumentFormat::Docx, EditableDocumentContent::Docx(doc)) => {
                assert_eq!(doc.paragraphs.len(), 1);
            }
            (EditableDocumentFormat::Xlsx, EditableDocumentContent::Xlsx(wb)) => {
                assert_eq!(wb.sheets.len(), 1);
                assert_eq!(wb.sheets[0].name, "Sheet1");
            }
            (EditableDocumentFormat::Pptx, EditableDocumentContent::Pptx(deck)) => {
                assert_eq!(deck.slides.len(), 1);
            }
            other => panic!("unexpected parsed document content: {other:?}"),
        }
    }

    // 7. Zero plaintext OOXML fragments or document names on blind sync-root disk.
    assert_zero_plaintext_fragments_on_disk(
        harness.sync_root.path(),
        &[
            "Quarterly Memo",
            "Étude",
            "Budget Model",
            "Board Deck",
            "word/document.xml",
            "xl/workbook.xml",
            "ppt/presentation.xml",
            "Sheet1",
        ],
    );
}

#[tokio::test]
async fn upload_and_office_create_enforce_bounded_manifest_cap() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = TempDir::new().unwrap();
    let owner_email = "owner-mcap@veil.example";
    let owner_pw = "OwnerPass!2026#MCap";
    let owner_pass = "OwnerVault!2026#MCap";
    let device_id = "dev_mcap_owner";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;
    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Bounded Manifest Cap")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // Exceed Daybreak #172 MAX_MANIFEST_BLOB_BYTES (8 MiB + 64 KiB) by 1 byte.
    let max_manifest_blob_bytes_plus_one: usize = 8 * 1024 * 1024 + 64 * 1024 + 1;
    spy.set_oversized_get_blob_bytes(max_manifest_blob_bytes_plus_one);
    spy.reset_counts();

    let office_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "ShouldFailBounded".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    match office_err {
        DesktopError::Storage(StorageError::StreamError(msg)) => {
            assert!(
                msg.contains("exceeded maximum allowed size"),
                "expected bounded stream cap error, got: {msg}"
            );
        }
        other => panic!(
            "expected DesktopError::Storage(StreamError) on oversized manifest, got: {other:?}"
        ),
    }
    assert_eq!(
        spy.put_count(),
        0,
        "no blob should be staged when manifest exceeds cap"
    );

    let local_file = harness.work_dir.path().join("bounded_upload.txt");
    fs::write(&local_file, b"hello bounded manifest").unwrap();
    let upload_err = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![local_file],
    )
    .await
    .unwrap_err();
    match upload_err {
        DesktopError::Storage(StorageError::StreamError(msg)) => {
            assert!(
                msg.contains("exceeded maximum allowed size"),
                "expected bounded stream cap error, got: {msg}"
            );
        }
        other => panic!(
            "expected DesktopError::Storage(StreamError) on oversized manifest during upload prepare, got: {other:?}"
        ),
    }
    assert_eq!(
        spy.put_count(),
        0,
        "no blob should be staged when manifest exceeds cap"
    );
}

#[tokio::test]
async fn upload_handles_file_larger_than_one_megabyte_end_to_end() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = TempDir::new().unwrap();
    let owner_email = "owner-large@veil.example";
    let owner_pw = "OwnerPass!2026#Large";
    let owner_pass = "OwnerVault!2026#Large";
    let device_id = "dev_large_owner";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;
    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Large Upload Suite")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // 1.5 MiB (> 1 MiB) deterministic payload with a sentinel marker to verify zero disk leakage.
    let sentinel = b"LARGE_UPLOAD_SECRET_SENTINEL_176_MULTI_CHUNK";
    let payload_len = 1_572_864usize;
    let mut expected: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i.wrapping_mul(17).wrapping_add(3)) & 0xFF).unwrap())
        .collect();
    expected[..sentinel.len()].copy_from_slice(sentinel);
    let tail_start = payload_len - sentinel.len();
    expected[tail_start..].copy_from_slice(sentinel);

    let host_file = harness.work_dir.path().join("Telemetry_1_5MiB.bin");
    fs::write(&host_file, &expected).unwrap();

    let res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/LargeFiles".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![host_file],
    )
    .await
    .unwrap();
    assert!(!res.cancelled);
    assert_eq!(res.failed.len(), 0);
    assert_eq!(res.uploaded.len(), 1);
    assert_eq!(
        res.uploaded[0].plaintext_bytes,
        u64::try_from(payload_len).unwrap()
    );
    assert_eq!(
        res.uploaded[0].virtual_path,
        "/LargeFiles/Telemetry_1_5MiB.bin"
    );

    let opened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res.uploaded[0].resource_id.clone(),
            device_id: Some(device_id.to_owned()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let (_, decrypted) = state
        .with_active_document_plaintext(
            opened.document_session_id,
            Some(session_id),
            |_sid, _dto, bytes| Ok(bytes.to_vec()),
        )
        .unwrap();
    assert_eq!(decrypted.len(), payload_len);
    assert_eq!(decrypted, expected);

    assert_zero_plaintext_fragments_on_disk(
        harness.sync_root.path(),
        &[
            "LARGE_UPLOAD_SECRET_SENTINEL_176_MULTI_CHUNK",
            "Telemetry_1_5MiB.bin",
        ],
    );
}

#[tokio::test]
async fn upload_picker_rejects_inline_passphrase_before_invoking_native_dialog() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = TempDir::new().unwrap();
    let owner_email = "owner-picker@veil.example";
    let owner_pw = "OwnerPass!2026#Picker";
    let owner_pass = "OwnerVault!2026#Picker";
    let device_id = "dev_picker_owner";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;
    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Picker Passphrase Guard")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    // 1. Passing an inline passphrase to the interactive picker entrypoint MUST fail closed
    //    BEFORE invoking the OS picker so zero unregistered passphrase ever crosses `.await`.
    let picker_invoked = Arc::new(AtomicBool::new(false));
    let picker_flag = Arc::clone(&picker_invoked);
    let err = upload_workspace_files_with_picker_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        move || {
            picker_flag.store(true, Ordering::SeqCst);
            async { Ok(None) }
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, DesktopError::InvalidInput(_)),
        "expected InvalidInput when inline passphrase is sent to picker command, got: {err:?}"
    );
    assert!(
        !picker_invoked.load(Ordering::SeqCst),
        "native picker MUST NOT be invoked when inline passphrase is provided"
    );

    // 2. With passphrase: None and unlocked vault, picker executes cleanly and uploads the file.
    let valid_file = harness.work_dir.path().join("PickerClean.txt");
    fs::write(&valid_file, b"unlocked vault picker upload").unwrap();
    let picker_called = Arc::new(AtomicBool::new(false));
    let picker_called_clone = Arc::clone(&picker_called);
    let picked_path = valid_file.clone();
    let ok = upload_workspace_files_with_picker_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        move || {
            picker_called_clone.store(true, Ordering::SeqCst);
            async move { Ok(Some(vec![picked_path])) }
        },
    )
    .await
    .unwrap();
    assert!(picker_called.load(Ordering::SeqCst));
    assert!(!ok.cancelled);
    assert_eq!(ok.uploaded.len(), 1);
    assert_eq!(ok.uploaded[0].filename, "PickerClean.txt");
}

#[tokio::test]
async fn upload_and_office_create_reject_bidi_and_windows_reserved_device_names() {
    let harness = Story176Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = TempDir::new().unwrap();
    let owner_email = "owner-names@veil.example";
    let owner_pw = "OwnerPass!2026#Names";
    let owner_pass = "OwnerVault!2026#Names";
    let device_id = "dev_names_owner";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            device_id,
            owner_pass,
        )
        .await;
    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Filename Hardening Suite")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .seed_workspace_manifest(owner_cfg.path(), &owner_totp, owner_pass, &ws_id)
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_and_unlock_vault(
            &state,
            owner_email,
            owner_pw,
            &owner_totp,
            device_id,
            owner_pass,
        )
        .await;

    spy.reset_counts();

    // 1. Upload rejects Bidi/RLO filenames & Windows reserved device names with sanitized IPC filenames.
    let bidi_path = harness.work_dir.path().join("invoice_\u{202E}fdp.exe");
    let con_path = harness.work_dir.path().join("CON.docx");
    let nul_path = harness.work_dir.path().join("nul.tar.gz");
    let lpt1_path = harness.work_dir.path().join("LPT1");
    let upload_res = upload_workspace_files_from_paths_inner(
        &state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(device_id.to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![bidi_path, con_path, nul_path, lpt1_path],
    )
    .await
    .unwrap();
    assert_eq!(upload_res.uploaded.len(), 0);
    assert_eq!(upload_res.failed.len(), 4);
    for failure in &upload_res.failed {
        assert_eq!(failure.code, "invalid_filename");
        assert!(
            !failure.filename.contains('\u{202E}'),
            "sanitized IPC failure filename must strip Bidi override chars"
        );
    }
    assert_eq!(upload_res.failed[0].filename, "invoice_fdp.exe");

    // 2. Blank Office document creation rejects Bidi/format chars and Windows reserved names.
    for (bad_title, fmt) in [
        ("Memo\u{202E}fdp", OfficeDocumentFormat::Docx),
        ("Budget\u{FEFF}Q4", OfficeDocumentFormat::Xlsx),
        ("Deck\u{2066}Final", OfficeDocumentFormat::Pptx),
        ("CON", OfficeDocumentFormat::Docx),
        ("PRN.xlsx", OfficeDocumentFormat::Xlsx),
        ("AUX", OfficeDocumentFormat::Pptx),
        ("NUL.docx", OfficeDocumentFormat::Docx),
        ("COM9", OfficeDocumentFormat::Xlsx),
        ("LPT1.pptx", OfficeDocumentFormat::Pptx),
    ] {
        let err = create_office_document_inner(
            &state,
            CreateOfficeDocumentRequest {
                workspace_id: ws_id.clone(),
                folder_path: "/".to_owned(),
                title: bad_title.to_owned(),
                format: fmt,
                passphrase: None,
                device_id: Some(device_id.to_owned()),
                expected_session_id: Some(session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for title `{bad_title}`, got: {err:?}"
        );
    }

    assert_eq!(
        spy.put_count(),
        0,
        "no blobs should be written for rejected filenames"
    );
}
