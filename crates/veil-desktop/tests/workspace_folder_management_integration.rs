//! End-to-end integration tests for GitHub Story #181:
//! First-Class Nested Folders & Folder/File Management (Create, Rename, Move, Delete)
//! in Veil Desktop.
//!
//! Uses a real in-memory `veil-server` + `SpyStorageBackend<InMemoryBlobStore>` +
//! `DesktopAppState` to verify:
//! 1. Legacy manifest (no `folders`) compatibility and seamless V3 upgrade on folder creation.
//! 2. Multi-segment nested folder creation (`Finance/2026/Q4`) with ZERO dummy `Readme.md`
//!    files, persisting empty nested folders through `list_workspace_entries` &
//!    `browse_workspace_tree` with accurate counts and deterministic sorting.
//! 3. File & folder subtree rename (with `res:` custom attributes preserved, sibling prefix
//!    isolation, and case-only self-rename `/reports` -> `/Reports`).
//! 4. File & folder subtree move (into `/` and nested folders, `res:` preserved, source
//!    non-root parent preserved when moving out its last child, cycle/descendant/no-op/
//!    nonexistent destination rejection).
//! 5. Open-document session synchronization on rename & move: saving with key rotation lands
//!    at the NEW virtual path and never resurrects the old path.
//! 6. Depth (> 64), invalid name, and file/folder collision rejection (including creating an
//!    Office document or wiki page colliding with an explicit empty folder).
//! 7. `delete_workspace_item`: single file delete preserving non-root parent + blob cleanup,
//!    empty folder delete, non-empty folder fail-closed `folder_not_empty` with structured
//!    child counts and zero path leakage, `recursive: true` subtree delete + post-commit
//!    orphan blob cleanup, shared-blob preservation, manifest-blob non-deletion, and
//!    best-effort cleanup resilience when `delete_blob` fails.
//! 8. Optimistic concurrency (`WriteCondition::IfMatch`) retry succeeding on benign conflict
//!    and re-validating cleanly when a concurrent writer creates a conflicting folder.
//! 9. Security invariants: `ViewOnly` capability denial, locked vault rejection, inline
//!    `passphrase` JSON rejection, expired TOTP step-up rejection, `expected_session_id`
//!    mismatch, mid-`.await` session lock / workspace switch / display-protection failure
//!    continuity checks, zero plaintext path leakage in error strings and request `Debug`.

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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, EncryptedDeviceKeystore, ScriptedSecretInput, SecretText, SessionStore,
    VeilApiClient, ephemeral_retrieve_verified, run_cli_with_io_and_clock,
};
use veil_crypto::{
    EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, OpaqueBlobName, PurgeRegistry,
    WorkspaceId as CryptoWsId,
};
use veil_desktop::{
    BrowseWorkspaceRequest, ChannelSyncEventSink, CreateOfficeDocumentRequest,
    CreateWikiPageRequest, CreateWikiSubpageRequest, CreateWorkspaceFolderRequest,
    DeleteWorkspaceItemRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DisplayProtectionConfig, DisplayProtectionEnforcement, DisplayProtectionManager,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ListWorkspaceEntriesRequest, LoginRequest,
    MoveWorkspaceItemRequest, OfficeDocumentFormat, RenameWorkspaceItemRequest,
    SessionLifecycleStatus, SwitchWorkspaceRequest, UnlockVaultRequest, VerifyTotpRequest,
    WorkspaceItemKind, WorkspaceSyncManager, WorkspaceTreeNodeDto, create_office_document_inner,
    create_workspace_folder_inner, delete_workspace_item_inner, move_workspace_item_inner,
    rename_workspace_item_inner, wiki_create_page_inner, wiki_create_subpage_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    BlobAddress, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture, InMemoryBlobStore,
    NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream,
    VersionToken, WorkspaceId as StorageWsId, WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "veil-story-181-it-bootstrap-2026";

type StorageHook = Box<dyn FnOnce() + Send>;
type AsyncStorageHook = BoxFuture<'static, ()>;

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    deleted_blob_ids: Mutex<Vec<String>>,
    fail_next_if_match_conflicts: AtomicUsize,
    fail_delete_blob: AtomicBool,
    on_get_blob_hook: Mutex<Option<StorageHook>>,
    on_delete_blob_hook: Mutex<Option<StorageHook>>,
    on_conflict_hook: Mutex<Option<AsyncStorageHook>>,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            deleted_blob_ids: Mutex::new(Vec::new()),
            fail_next_if_match_conflicts: AtomicUsize::new(0),
            fail_delete_blob: AtomicBool::new(false),
            on_get_blob_hook: Mutex::new(None),
            on_delete_blob_hook: Mutex::new(None),
            on_conflict_hook: Mutex::new(None),
        }
    }

    fn set_fail_next_if_match_conflicts(&self, count: usize) {
        self.fail_next_if_match_conflicts
            .store(count, Ordering::SeqCst);
    }

    fn set_fail_delete_blob(&self, fail: bool) {
        self.fail_delete_blob.store(fail, Ordering::SeqCst);
    }

    fn set_on_get_blob_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_get_blob_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn set_on_delete_blob_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_delete_blob_hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn set_on_conflict_hook<Fut>(&self, fut: Fut)
    where
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        *self.on_conflict_hook.lock().unwrap() = Some(Box::pin(fut));
    }

    fn put_count(&self) -> usize {
        self.put_calls.load(Ordering::SeqCst)
    }

    fn delete_count(&self) -> usize {
        self.delete_calls.load(Ordering::SeqCst)
    }

    fn deleted_blobs(&self) -> Vec<String> {
        self.deleted_blob_ids.lock().unwrap().clone()
    }

    fn reset_counts(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.deleted_blob_ids.lock().unwrap().clear();
    }
}

impl<B: StorageBackend + Send + Sync> StorageBackend for SpyStorageBackend<B> {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.unmount_workspace(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<StorageWsId>, StorageError>> {
        self.inner.mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        self.inner.is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        let hook = self.on_get_blob_hook.lock().unwrap().take();
        Box::pin(async move {
            let res = self.inner.get_blob(address).await;
            if let Some(cb) = hook {
                cb();
            }
            res
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        if matches!(
            condition,
            WriteCondition::IfMatch(_) | WriteCondition::IfNotExists
        ) {
            let prev = self.fail_next_if_match_conflicts.load(Ordering::SeqCst);
            if prev > 0
                && self
                    .fail_next_if_match_conflicts
                    .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                let hook = self.on_conflict_hook.lock().unwrap().take();
                let ws_id = address.workspace_id.as_str().to_owned();
                let blob_id = address.blob_id.as_str().to_owned();
                return Box::pin(async move {
                    if let Some(fut) = hook {
                        fut.await;
                    }
                    Err(StorageError::Conflict {
                        workspace_id: ws_id,
                        blob_id,
                        expected: Some("stale-v1".to_owned()),
                        actual: Some("concurrent-v2".to_owned()),
                    })
                });
            }
        }
        self.inner.put_blob_atomic(address, stream, condition)
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.deleted_blob_ids
            .lock()
            .unwrap()
            .push(address.blob_id.as_str().to_owned());
        if let Some(cb) = self.on_delete_blob_hook.lock().unwrap().take() {
            cb();
        }
        if self.fail_delete_blob.load(Ordering::SeqCst) {
            return Box::pin(async move {
                Err(StorageError::BackendUnavailable(
                    "injected transient delete_blob failure".to_owned(),
                ))
            });
        }
        self.inner.delete_blob(address, expected_version)
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        self.inner.list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a StorageWsId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        self.inner.watch_sync_state(workspace_id)
    }
}

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct Story181Harness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl Story181Harness {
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
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 40;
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
            "story181-it".to_owned(),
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

    async fn create_workspace(
        &self,
        cli_cfg: &Path,
        totp_secret: &str,
        passphrase: &str,
        name: &str,
    ) -> String {
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let mut input = ScriptedSecretInput::from_stdin_lines([code, passphrase.to_owned()]);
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

    async fn seed_legacy_file_in_sync_root(
        &self,
        cli_cfg: &Path,
        totp_secret: &str,
        passphrase: &str,
        workspace_id: &str,
        virtual_path: &str,
        content: &[u8],
    ) {
        let local_path = self
            .work_dir
            .path()
            .join(format!("seed_{}.md", uuid::Uuid::new_v4()));
        fs::write(&local_path, content).unwrap();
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
                    virtual_path,
                    "--mime-type",
                    "text/markdown",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut input,
            )
            .await;
    }

    /// Copies all encrypted blobs written by the CLI into `sync_root` into an
    /// `InMemoryBlobStore` (and mounts the workspace) so tests run deterministically
    /// over `SpyStorageBackend<InMemoryBlobStore>` without touching host files.
    async fn import_sync_root_into_in_memory_store(
        &self,
        workspace_id: &str,
        store: &InMemoryBlobStore,
    ) {
        let storage_ws_id = StorageWsId::new(workspace_id).unwrap();
        store.mount_workspace(&storage_ws_id).await.unwrap();
        let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        nc.mount_workspace(&storage_ws_id).await.unwrap();
        for meta in nc.list_blobs(&storage_ws_id).await.unwrap() {
            let addr = BlobAddress::new(storage_ws_id.clone(), meta.id);
            let (bytes, _) = nc
                .get_blob(&addr)
                .await
                .unwrap()
                .into_bytes_bounded(16 * 1024 * 1024)
                .await
                .unwrap();
            store
                .put_blob_atomic(&addr, BlobStream::from_bytes(bytes), WriteCondition::Any)
                .await
                .unwrap();
        }
    }

    fn build_desktop_state<B: StorageBackend + 'static>(
        &self,
        desktop_cfg: &Path,
        backend: Arc<B>,
    ) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: self.server_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: desktop_cfg.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                        sync_root: None,
                    },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::BestEffort,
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
        assert_eq!(first.status, SessionLifecycleStatus::PendingTotp);
        let verified = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
        assert_eq!(verified.status, SessionLifecycleStatus::Authenticated);
        let unlocked = state
            .unlock_vault(UnlockVaultRequest {
                passphrase: SecretText::new(passphrase.to_owned()),
                device_id: Some(device_id.to_owned()),
            })
            .await
            .unwrap();
        assert!(unlocked.vault_unlocked);
        verified.session_id.unwrap()
    }

    async fn refresh_step_up(&self, state: &DesktopAppState, totp_secret: &str) {
        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let _ = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
    }
}

fn find_folder<'a>(
    nodes: &'a [WorkspaceTreeNodeDto],
    target_path: &str,
) -> Option<&'a WorkspaceTreeNodeDto> {
    for node in nodes {
        if let WorkspaceTreeNodeDto::Folder { path, children, .. } = node {
            if path == target_path {
                return Some(node);
            }
            if let Some(found) = find_folder(children, target_path) {
                return Some(found);
            }
        }
    }
    None
}

async fn setup_single_editor_workspace() -> (
    Story181Harness,
    TempDir,
    Arc<SpyStorageBackend<InMemoryBlobStore>>,
    Arc<DesktopAppState>,
    String,
    String,
    String,
    String,
    uuid::Uuid,
) {
    let harness = Story181Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = tempfile::tempdir().unwrap();
    let email = "alice@veil.test";
    let password = "AliceStrongPassword!2026";
    let device_id = "dev_alice_181";
    let passphrase = "AliceVaultPassphrase!2026";
    let (alice_uid, alice_totp) = harness
        .provision_user(alice_cfg.path(), email, password, device_id, passphrase)
        .await;

    let ws_id = harness
        .create_workspace(alice_cfg.path(), &alice_totp, passphrase, "Story 181 Vault")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &alice_uid, "owner")
        .await;

    // Seed a legacy manifest with a nested file `/Legacy/Intro.md` and zero explicit folders.
    harness
        .seed_legacy_file_in_sync_root(
            alice_cfg.path(),
            &alice_totp,
            passphrase,
            &ws_id,
            "/Legacy/Intro.md",
            b"# Legacy Intro\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    harness
        .import_sync_root_into_in_memory_store(&ws_id, &mem_store)
        .await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));
    let state = harness.build_desktop_state(alice_cfg.path(), Arc::clone(&spy));

    let sid = harness
        .login_and_unlock_vault(&state, email, password, &alice_totp, device_id, passphrase)
        .await;

    (
        harness,
        alice_cfg,
        spy,
        state,
        ws_id,
        alice_totp,
        device_id.to_owned(),
        passphrase.to_owned(),
        sid,
    )
}

#[tokio::test]
async fn legacy_manifest_nested_folder_create_and_tree_materialization_without_readme() {
    let (harness, _cfg, _spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());

    // 1. Legacy manifest (no explicit folders) lists & builds tree cleanly.
    let initial_listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(initial_listing.folders, Vec::<String>::new());
    assert_eq!(initial_listing.entries.len(), 1);
    assert_eq!(initial_listing.entries[0].virtual_path, "/Legacy/Intro.md");

    // 2. Create multi-segment nested folder `/Finance/2026/Q4` at root — ZERO Readme.md!
    let created = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Finance/2026/Q4".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(created.workspace_id, ws_id);
    assert_eq!(created.folder_path, "/Finance/2026/Q4");
    assert_eq!(
        created.created_folders,
        vec![
            "/Finance".to_owned(),
            "/Finance/2026".to_owned(),
            "/Finance/2026/Q4".to_owned(),
        ]
    );
    assert!(created.manifest_revision > initial_listing.manifest_revision);

    // 3. Create nested subfolder under existing `/Finance/2026/Q4` -> `/Finance/2026/Q4/Audits/Drafts`.
    let nested = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/Finance/2026/Q4".to_owned(),
            folder_name: "Audits/Drafts".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(nested.folder_path, "/Finance/2026/Q4/Audits/Drafts");
    assert_eq!(
        nested.created_folders,
        vec![
            "/Finance/2026/Q4/Audits".to_owned(),
            "/Finance/2026/Q4/Audits/Drafts".to_owned(),
        ]
    );

    // 4. Verify ZERO dummy `Readme.md` files were created and empty nested folders materialize in tree.
    let (sync_sink, _sync_rx) = ChannelSyncEventSink::channel();
    let tree = sync_mgr
        .browse_workspace_tree(
            &state,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                passphrase: None,
                device_id: Some(device_id.clone()),
            },
            sync_sink,
        )
        .await
        .unwrap();
    assert_eq!(tree.total_files, 1);
    assert!(
        tree.entries
            .iter()
            .all(|e| !e.virtual_path.ends_with("Readme.md"))
    );
    // Folders: /Finance, /Finance/2026, /Finance/2026/Q4, /Finance/2026/Q4/Audits,
    // /Finance/2026/Q4/Audits/Drafts, /Legacy = 6.
    assert_eq!(tree.total_folders, 6);

    // Sorted folders-first case-insensitively: Finance before Legacy.
    match &tree.nodes[0] {
        WorkspaceTreeNodeDto::Folder {
            name,
            path,
            file_count,
            conflict_count,
            ..
        } => {
            assert_eq!(name, "Finance");
            assert_eq!(path, "/Finance");
            assert_eq!(*file_count, 0);
            assert_eq!(*conflict_count, 0);
        }
        WorkspaceTreeNodeDto::File { .. } => panic!("expected Finance folder first"),
    }
    let drafts = find_folder(&tree.nodes, "/Finance/2026/Q4/Audits/Drafts").unwrap();
    match drafts {
        WorkspaceTreeNodeDto::Folder {
            name,
            file_count,
            conflict_count,
            children,
            ..
        } => {
            assert_eq!(name, "Drafts");
            assert_eq!(*file_count, 0);
            assert_eq!(*conflict_count, 0);
            assert_eq!(children.as_slice(), []);
        }
        WorkspaceTreeNodeDto::File { .. } => panic!("expected Drafts folder"),
    }

    // 5. Creating a file or wiki page colliding with an explicit empty folder MUST fail closed.
    let office_collision = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Finance/2026".to_owned(),
            title: "Q4".to_owned(), // becomes Q4.docx -> wait, create folder Q4.docx first!
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await;
    assert!(office_collision.is_ok());

    // Create explicit empty folder `/Reports.docx` and `/WikiPage.md` and verify both
    // `create_office_document_inner` and `wiki_create_page_inner` reject exact/case-insensitive collisions.
    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Reports.docx".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "WikiPage.md".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let office_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "reports".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(office_err, DesktopError::Conflict(_)));

    let wiki_err = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/wikipage.md".to_owned(),
            initial_content: SecretText::new("# Colliding Wiki".to_owned()),
            passphrase: None,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(wiki_err, DesktopError::Conflict(_)));
    let _ = harness;
}

#[tokio::test]
async fn rename_and_move_preserve_subtrees_attributes_parents_and_reject_invalid_targets() {
    let (_harness, _cfg, _spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    // Create `/Alpha/Sub/Empty`, `/Alpha2`, `/Archive`, and files inside `/Alpha/Sub` & `/Alpha2`.
    for folder in ["Alpha/Sub/Empty", "Alpha2", "Archive", "reports"] {
        create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    }
    let alpha_doc = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Alpha/Sub/Notes.md".to_owned(),
            initial_content: SecretText::new("# Alpha Notes\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let sibling_doc = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Alpha2/Sibling.md".to_owned(),
            initial_content: SecretText::new("# Sibling\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 1. Subtree folder rename `/Alpha` -> `/Beta`: preserves `res:`, rewrites nested empty
    //    subfolders, leaves sibling `/Alpha2/Sibling.md` untouched.
    let renamed_folder = rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha".to_owned(),
            new_name: "Beta".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(renamed_folder.old_path, "/Alpha");
    assert_eq!(renamed_folder.new_path, "/Beta");
    assert_eq!(renamed_folder.updated_file_count, 1);
    assert_eq!(renamed_folder.updated_folder_count, 3); // /Beta, /Beta/Sub, /Beta/Sub/Empty

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    let beta_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Beta/Sub/Notes.md")
        .expect("Notes.md should be under /Beta/Sub");
    assert_eq!(
        beta_entry.resource_id.as_deref(),
        Some(alpha_doc.resource_id.as_str())
    );
    let sibling_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Alpha2/Sibling.md")
        .expect("sibling /Alpha2/Sibling.md must be untouched");
    assert_eq!(
        sibling_entry.resource_id.as_deref(),
        Some(sibling_doc.resource_id.as_str())
    );
    assert!(listing.folders.contains(&"/Beta/Sub/Empty".to_owned()));
    assert!(!listing.folders.iter().any(|f| f == "/Alpha"));

    // 2. Case-only self-rename `/reports` -> `/Reports` succeeds.
    let case_renamed = rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/reports".to_owned(),
            new_name: "Reports".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(case_renamed.old_path, "/reports");
    assert_eq!(case_renamed.new_path, "/Reports");

    // 3. File rename `/Beta/Sub/Notes.md` -> `/Beta/Sub/Summary.md` preserves `resource_id`.
    let renamed_file = rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Beta/Sub/Notes.md".to_owned(),
            new_name: "Summary.md".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(renamed_file.new_path, "/Beta/Sub/Summary.md");
    assert_eq!(renamed_file.updated_file_count, 1);
    assert_eq!(renamed_file.updated_folder_count, 0);

    // 4. Move folder subtree `/Beta` into `/Archive` -> `/Archive/Beta`.
    let moved_folder = move_workspace_item_inner(
        &state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Beta".to_owned(),
            destination_folder_path: "/Archive".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved_folder.destination_path, "/Archive/Beta");
    assert_eq!(moved_folder.moved_file_count, 1);
    assert_eq!(moved_folder.moved_folder_count, 3);

    // 5. Move sole file out of implicit legacy folder `/Legacy/Intro.md` into `/` ->
    //    preserves `/Legacy` in `manifest.folders` so parent does not vanish!
    let moved_legacy = move_workspace_item_inner(
        &state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/Legacy/Intro.md".to_owned(),
            destination_folder_path: "/".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved_legacy.destination_path, "/Intro.md");

    let listing_after_move = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    assert!(listing_after_move.folders.contains(&"/Legacy".to_owned()));
    let moved_summary = listing_after_move
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Archive/Beta/Sub/Summary.md")
        .unwrap();
    assert_eq!(
        moved_summary.resource_id.as_deref(),
        Some(alpha_doc.resource_id.as_str())
    );

    // 6. Reject move into self, into descendant, into current parent (no-op), and into
    //    nonexistent destination.
    for (src, dst) in [
        ("/Archive/Beta", "/Archive/Beta"),
        ("/Archive/Beta", "/Archive/Beta/Sub"),
        ("/Archive/Beta", "/Archive"),
        ("/Archive/Beta", "/DoesNotExist"),
    ] {
        let err = move_workspace_item_inner(
            &state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                source_path: src.to_owned(),
                destination_folder_path: dst.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for move {src} -> {dst}, got {err:?}"
        );
        // Zero decrypted path leakage in error string!
        assert!(!err.to_string().contains("Archive"));
        assert!(!err.to_string().contains("Beta"));
    }

    // 7. Reject depth > 64, collisions, root rename, and adversarial names.
    let deep_64 = (0..64)
        .map(|i| format!("l{i}"))
        .collect::<Vec<_>>()
        .join("/");
    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: deep_64.clone(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    let depth_65_err = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: format!("/{deep_64}"),
            folder_name: "Overflow".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(depth_65_err, DesktopError::InvalidInput(_)));

    // Case-insensitive collision on rename (`/Alpha2` -> `reports` collides with `/Reports`).
    let collision_err = rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha2".to_owned(),
            new_name: "reports".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(collision_err, DesktopError::Conflict(_)));

    // Reject adversarial names in create/rename.
    for bad in [
        "..",
        "A\\B",
        "Bad\u{202E}Name",
        "CON",
        "NUL.txt",
        "%2e%2e",
        "res_workspace_manifest",
        &"x".repeat(201),
    ] {
        let err = create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: bad.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));
    }
}

#[tokio::test]
async fn open_document_session_stays_synced_on_rename_and_move_and_saves_to_new_path() {
    let (harness, _cfg, _spy, state, ws_id, totp, device_id, pass, sid) =
        setup_single_editor_workspace().await;

    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Drafts".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Published".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let created = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Drafts/Spec.md".to_owned(),
            initial_content: SecretText::new("# Initial Spec\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Open document session & editor channel.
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
                resource_id: created.resource_id.clone(),
                device_id: Some(device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    assert_eq!(opened.document.virtual_path, "/Drafts/Spec.md");

    // 1. Rename the open file: `/Drafts/Spec.md` -> `/Drafts/FinalSpec.md`.
    rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Drafts/Spec.md".to_owned(),
            new_name: "FinalSpec.md".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    // 2. Move the parent folder `/Drafts` into `/Published` -> `/Published/Drafts/FinalSpec.md`.
    move_workspace_item_inner(
        &state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Drafts".to_owned(),
            destination_folder_path: "/Published".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    // Verify `session_state` reports synced `virtual_path` & `original_filename`.
    let sess_snapshot = state.session_state();
    let active_summary = sess_snapshot
        .open_document_sessions
        .iter()
        .find(|d| d.document_session_id == doc_id)
        .unwrap();
    assert_eq!(
        active_summary.virtual_path,
        "/Published/Drafts/FinalSpec.md"
    );
    assert_eq!(active_summary.original_filename, "FinalSpec.md");

    // Apply an edit and save WITH key rotation (`rotate_key: true`).
    editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Updated Final Spec\n".to_owned(),
                },
            },
        )
        .unwrap();
    harness.refresh_step_up(&state, &totp).await;

    let saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(pass)),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(saved.rotated);

    // Manifest MUST have the rotated blob at `/Published/Drafts/FinalSpec.md` and MUST NOT
    // resurrect `/Drafts/Spec.md` or `/Drafts/FinalSpec.md`!
    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id),
        })
        .await
        .unwrap();
    let new_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Published/Drafts/FinalSpec.md")
        .expect("saved entry must be at /Published/Drafts/FinalSpec.md");
    assert_eq!(new_entry.opaque_blob_id, saved.opaque_blob_id);
    assert!(
        !listing.entries.iter().any(
            |e| e.virtual_path == "/Drafts/Spec.md" || e.virtual_path == "/Drafts/FinalSpec.md"
        )
    );
}

#[tokio::test]
async fn delete_workspace_item_handles_non_empty_recursive_shared_blobs_and_cleanup_errors() {
    let (_harness, _cfg, spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    // Create folders & files:
    // `/EmptyDir`
    // `/Project/Sub/A.md`, `/Project/Sub/B.md`, `/Project/EmptyChild`
    for folder in ["EmptyDir", "Project/Sub", "Project/EmptyChild", "SingleDir"] {
        create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    }
    let file_single = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/SingleDir/Solo.md".to_owned(),
            initial_content: SecretText::new("# Solo\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let file_a = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Project/Sub/A.md".to_owned(),
            initial_content: SecretText::new("# A\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let file_b = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Project/Sub/B.md".to_owned(),
            initial_content: SecretText::new("# B\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let listing_before = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    let _manifest_blob_id = listing_before.manifest_blob_id.clone();

    // 1. Delete single file `/SingleDir/Solo.md`: preserves `/SingleDir`, cleans up blob post-commit.
    spy.reset_counts();
    let del_single = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/SingleDir/Solo.md".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_single.deleted_file_count, 1);
    assert_eq!(del_single.deleted_folder_count, 0);
    assert_eq!(del_single.deleted_blob_count, 1);
    assert_eq!(del_single.deleted_paths, vec!["/SingleDir/Solo.md"]);
    let deleted_after_single = spy.deleted_blobs();
    assert!(deleted_after_single.contains(&file_single.opaque_blob_id));
    assert_eq!(
        deleted_after_single.len(),
        2,
        "expected superseded old manifest blob plus deleted file blob"
    );

    let after_single = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    assert!(after_single.folders.contains(&"/SingleDir".to_owned()));
    assert!(
        !after_single
            .entries
            .iter()
            .any(|e| e.virtual_path == "/SingleDir/Solo.md")
    );

    // 2. Delete empty folder `/EmptyDir` succeeds with `recursive: false`.
    let del_empty = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/EmptyDir".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_empty.deleted_file_count, 0);
    assert_eq!(del_empty.deleted_folder_count, 1);
    assert_eq!(del_empty.deleted_blob_count, 0);
    assert_eq!(del_empty.deleted_paths, vec!["/EmptyDir"]);

    // 3. Delete non-empty folder `/Project` with `recursive: false` fails closed with structured
    //    `folder_not_empty` + child counts and ZERO storage mutations or path leakage!
    spy.reset_counts();
    let non_empty_err = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Project".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(spy.put_count(), 0);
    assert_eq!(spy.delete_count(), 0);
    assert!(matches!(
        non_empty_err,
        DesktopError::FolderNotEmpty {
            child_file_count: 2,
            child_folder_count: 2,
            restricted_file_count: 0,
        }
    ));
    let dto = non_empty_err.to_ipc_dto();
    assert_eq!(dto.code, "folder_not_empty");
    assert_eq!(
        dto.message,
        "Folder is not empty; confirm deletion to remove all items inside."
    );
    assert_eq!(dto.child_file_count, Some(2));
    assert_eq!(dto.child_folder_count, Some(2));
    assert_eq!(dto.child_count, Some(4));
    assert_eq!(dto.restricted_file_count, Some(0));
    assert!(!dto.message.contains("Project"));

    // 4. Delete `/Project` with `recursive: true` atomically removes subtree and cleans up
    //    both unreferenced blobs post-commit while NEVER deleting the manifest blob.
    spy.reset_counts();
    let del_recursive = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Project".to_owned(),
            recursive: true,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_recursive.deleted_file_count, 2);
    assert_eq!(del_recursive.deleted_folder_count, 3); // /Project, /Project/Sub, /Project/EmptyChild
    assert_eq!(del_recursive.deleted_blob_count, 2);
    assert_eq!(
        del_recursive.deleted_paths,
        vec![
            "/Project".to_owned(),
            "/Project/EmptyChild".to_owned(),
            "/Project/Sub".to_owned(),
            "/Project/Sub/A.md".to_owned(),
            "/Project/Sub/B.md".to_owned(),
        ]
    );
    let live_manifest_blob_id = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap()
        .manifest_blob_id;
    let deleted_blobs = spy.deleted_blobs();
    assert!(deleted_blobs.contains(&file_a.opaque_blob_id));
    assert!(deleted_blobs.contains(&file_b.opaque_blob_id));
    assert!(!deleted_blobs.contains(&live_manifest_blob_id));

    // Verify the live committed manifest blob still exists on storage!
    let storage_ws_id = StorageWsId::new(&ws_id).unwrap();
    let remaining_storage_blobs: Vec<String> = spy
        .list_blobs(&storage_ws_id)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert!(remaining_storage_blobs.contains(&live_manifest_blob_id));
    assert!(!remaining_storage_blobs.contains(&file_a.opaque_blob_id));
    assert!(!remaining_storage_blobs.contains(&file_b.opaque_blob_id));

    // 5. Best-effort post-commit blob cleanup resilience: injecting a `delete_blob` error
    //    MUST NOT fail `delete_workspace_item` after manifest commit!
    let resilient_doc = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Resilient.md".to_owned(),
            initial_content: SecretText::new("# Resilient\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    spy.reset_counts();
    spy.set_fail_delete_blob(true);
    let del_resilient = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/Resilient.md".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    spy.set_fail_delete_blob(false);
    assert_eq!(del_resilient.deleted_file_count, 1);
    assert_eq!(del_resilient.deleted_blob_count, 0);
    assert!(spy.deleted_blobs().contains(&resilient_doc.opaque_blob_id));
    assert_eq!(spy.deleted_blobs().len(), 2);

    // 6. Reject deleting root `/`.
    let root_err = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/".to_owned(),
            recursive: true,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(root_err, DesktopError::InvalidInput(_)));
}

#[tokio::test]
async fn shared_blob_is_preserved_until_last_referencing_entry_is_deleted() {
    let (harness, cfg, spy, state, ws_id, _totp, device_id, pass, sid) =
        setup_single_editor_workspace().await;

    // Create a file `/SharedOne.md`, then directly duplicate its `OpaqueBlobName` into
    // `/SharedTwo.md` inside the encrypted manifest (using the workspace's real WKEK via
    // local keystore) to simulate two entries referencing the same blob.
    let shared_doc = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/SharedOne.md".to_owned(),
            initial_content: SecretText::new("# Shared Blob\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    let storage_ws_id = StorageWsId::new(&ws_id).unwrap();
    let manifest_addr = BlobAddress::new(
        storage_ws_id.clone(),
        BlobId::new(&listing.manifest_blob_id).unwrap(),
    );
    let (raw_manifest, manifest_meta) = spy
        .get_blob(&manifest_addr)
        .await
        .unwrap()
        .into_bytes_bounded(10 * 1024 * 1024)
        .await
        .unwrap();

    // Unlock device keypair from test config dir to unwrap WKEK from the encrypted manifest
    // capability retrieved via `veil-server` API.
    let store = SessionStore::new(cfg.path().to_path_buf());
    let local_session = store.load_required().unwrap();
    let dev_id = veil_core::DeviceId::new(&device_id).unwrap();
    let keystore = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let op_registry = PurgeRegistry::new();
    let keypair = keystore
        .unlock_with_policy(
            &SecretText::new(pass),
            &op_registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
    let kp_handle = op_registry.register_secret(keypair);
    let api_client = VeilApiClient::new(&harness.server_url)
        .unwrap()
        .with_clock(harness.cli_clock())
        .with_dpop_signer(dev_id.clone(), kp_handle.clone());
    let resp = ephemeral_retrieve_verified(
        &api_client,
        &store,
        &local_session,
        None,
        &veil_core::WorkspaceId::new(&ws_id).unwrap(),
        &veil_core::ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &dev_id,
        Some(veil_cli::CapabilityAccessMode::Editable),
        harness.clock.now(),
    )
    .await
    .unwrap();
    let env = veil_cli::envelope_codec::find_active_device_envelope(
        &resp.envelopes,
        &device_id,
        resp.current_key_version,
    )
    .unwrap();
    let (wkek_buf, cipher) = kp_handle
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                env,
                kp,
                &ws_id,
                &device_id,
                resp.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })
        .unwrap();
    let wkek = veil_crypto::PayloadKey::from_secret_buffer(wkek_buf).unwrap();
    let crypto_ws_id = CryptoWsId::parse(&ws_id).unwrap();
    let enc = EncryptedWorkspaceManifest::from_bytes(&raw_manifest).unwrap();
    let mut manifest = enc
        .open(
            &crypto_ws_id,
            &wkek,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap();
    manifest
        .record_entry(
            "/SharedTwo.md",
            OpaqueBlobName::parse(&shared_doc.opaque_blob_id).unwrap(),
        )
        .unwrap();
    manifest
        .bump_revision(Utc::now().max(manifest.created_at))
        .unwrap();
    let resealed = EncryptedWorkspaceManifest::seal(
        &crypto_ws_id,
        &manifest,
        cipher,
        &wkek,
        veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    spy.put_blob_atomic(
        &manifest_addr,
        BlobStream::from_bytes(resealed),
        WriteCondition::IfMatch(manifest_meta.version),
    )
    .await
    .unwrap();

    // 1. Delete `/SharedOne.md` -> shared blob MUST NOT be deleted!
    spy.reset_counts();
    let del1 = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/SharedOne.md".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(del1.deleted_file_count, 1);
    assert_eq!(del1.deleted_blob_count, 0);
    assert!(
        !spy.deleted_blobs().contains(&shared_doc.opaque_blob_id),
        "shared blob MUST NOT be deleted while `/SharedTwo.md` still references it"
    );
    assert_eq!(
        spy.delete_count(),
        1,
        "only the superseded old manifest blob should be cleaned up"
    );

    // 2. Delete `/SharedTwo.md` -> now unreferenced, so shared blob IS deleted!
    spy.reset_counts();
    let del2 = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::File,
            target_path: "/SharedTwo.md".to_owned(),
            recursive: false,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(del2.deleted_file_count, 1);
    assert_eq!(del2.deleted_blob_count, 1);
    assert!(spy.deleted_blobs().contains(&shared_doc.opaque_blob_id));
    assert_eq!(spy.deleted_blobs().len(), 2);
}

#[tokio::test]
async fn optimistic_concurrency_if_match_retries_and_revalidates_concurrent_conflicts() {
    let (_harness, _cfg, spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    // 1. Inject a benign conflict on the first `IfMatch` put -> retry succeeds on attempt 2!
    spy.reset_counts();
    spy.set_fail_next_if_match_conflicts(1);
    let created = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "RetrySuccess".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(created.folder_path, "/RetrySuccess");
    assert_eq!(spy.put_count(), 2);

    // 2. Inject a conflict where a concurrent writer creates `/RaceFolder` BEFORE the retry
    //    re-reads the manifest -> retry MUST re-validate and fail closed with `Conflict`!
    let concurrent_state = Arc::clone(&state);
    let concurrent_ws = ws_id.clone();
    let concurrent_dev = device_id.clone();
    spy.reset_counts();
    spy.set_fail_next_if_match_conflicts(1);
    spy.set_on_conflict_hook(async move {
        create_workspace_folder_inner(
            &concurrent_state,
            CreateWorkspaceFolderRequest {
                workspace_id: concurrent_ws,
                parent_folder_path: "/".to_owned(),
                folder_name: "RaceFolder".to_owned(),
                device_id: Some(concurrent_dev),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    });

    let race_err = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id,
            parent_folder_path: "/".to_owned(),
            folder_name: "RaceFolder".to_owned(),
            device_id: Some(device_id),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(race_err, DesktopError::Conflict(_)));
}

#[tokio::test]
async fn security_invariants_enforce_view_only_vault_step_up_passphrase_and_continuity() {
    let harness = Story181Harness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            "owner@veil.test",
            "OwnerPassword!2026",
            "dev_owner_181",
            "OwnerVaultPass!2026",
        )
        .await;
    let viewer_cfg = tempfile::tempdir().unwrap();
    let (viewer_uid, viewer_totp) = harness
        .provision_user(
            viewer_cfg.path(),
            "viewer@veil.test",
            "ViewerPassword!2026",
            "dev_viewer_181",
            "ViewerVaultPass!2026",
        )
        .await;

    let ws_id = harness
        .create_workspace(
            owner_cfg.path(),
            &owner_totp,
            "OwnerVaultPass!2026",
            "Secured Vault",
        )
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &viewer_uid, "viewer")
        .await;

    harness
        .seed_legacy_file_in_sync_root(
            owner_cfg.path(),
            &owner_totp,
            "OwnerVaultPass!2026",
            &ws_id,
            "/Seed.md",
            b"# Seed\n",
        )
        .await;

    let mem_store = InMemoryBlobStore::new();
    harness
        .import_sync_root_into_in_memory_store(&ws_id, &mem_store)
        .await;
    let spy = Arc::new(SpyStorageBackend::wrap(mem_store));

    // 1. Inline `passphrase` field MUST be rejected at serde deserialization (`deny_unknown_fields`).
    assert!(
        serde_json::from_str::<CreateWorkspaceFolderRequest>(
            r#"{"workspace_id":"ws_1","folder_name":"A","passphrase":"bad"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RenameWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","current_path":"/A","new_name":"B","passphrase":"bad"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<MoveWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","source_path":"/A","destination_folder_path":"/","passphrase":"bad"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<DeleteWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","target_path":"/A","passphrase":"bad"}"#
        )
        .is_err()
    );

    // 2. ViewOnly user MUST be rejected with `CapabilityDenied` (zero storage writes).
    let viewer_state = harness.build_desktop_state(viewer_cfg.path(), Arc::clone(&spy));
    let viewer_session_id = harness
        .login_and_unlock_vault(
            &viewer_state,
            "viewer@veil.test",
            "ViewerPassword!2026",
            &viewer_totp,
            "dev_viewer_181",
            "ViewerVaultPass!2026",
        )
        .await;
    spy.reset_counts();
    let ro_err = create_workspace_folder_inner(
        &viewer_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "DeniedFolder".to_owned(),
            device_id: Some("dev_viewer_181".to_owned()),
            expected_session_id: Some(viewer_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(ro_err, DesktopError::CapabilityDenied(_)));
    assert_eq!(spy.put_count(), 0);
    assert!(!ro_err.to_string().contains("DeniedFolder"));

    // 3. Locked vault MUST be rejected with `VaultLocked`.
    let owner_state = harness.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    harness.advance_totp_window();
    let _ = owner_state
        .login(LoginRequest {
            email: "owner@veil.test".to_owned(),
            password: SecretText::new("OwnerPassword!2026".to_owned()),
            totp_code: None,
        })
        .await
        .unwrap();
    let code = harness.generate_totp_code(&owner_totp);
    let verified = owner_state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(code),
        })
        .await
        .unwrap();
    let owner_session_id = verified.session_id.unwrap();

    let locked_err = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "NoVault".to_owned(),
            device_id: Some("dev_owner_181".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(locked_err, DesktopError::VaultLocked(_)));

    // Unlock vault now.
    owner_state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("OwnerVaultPass!2026".to_owned()),
            device_id: Some("dev_owner_181".to_owned()),
        })
        .await
        .unwrap();

    // 4. `expected_session_id` mismatch MUST fail closed with `SessionLocked`.
    let wrong_sid_err = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "WrongSid".to_owned(),
            device_id: Some("dev_owner_181".to_owned()),
            expected_session_id: Some(uuid::Uuid::new_v4()),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(wrong_sid_err, DesktopError::SessionLocked(_)));

    // 5. Expired TOTP step-up MUST fail closed with `TotpRequired`.
    harness.clock.advance_secs(301);
    let totp_err = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "ExpiredStepUp".to_owned(),
            device_id: Some("dev_owner_181".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(totp_err, DesktopError::TotpRequired(_)));

    // Re-verify fresh step-up.
    harness.refresh_step_up(&owner_state, &owner_totp).await;

    // 6. Mid-`.await` workspace switch MUST fail closed with `SessionLocked` and zero writes!
    let sync_mgr = WorkspaceSyncManager::new();
    let owner_state_for_switch = Arc::clone(&owner_state);
    let ws_for_switch = ws_id.clone();
    let sync_mgr_ref = Arc::new(sync_mgr);
    let sync_mgr_for_hook = Arc::clone(&sync_mgr_ref);
    spy.reset_counts();
    spy.set_on_get_blob_hook(move || {
        let _ = sync_mgr_for_hook.switch_workspace(
            &owner_state_for_switch,
            SwitchWorkspaceRequest {
                target_workspace_id: Some(ws_for_switch),
            },
        );
    });
    let switch_err = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "InterruptedBySwitch".to_owned(),
            device_id: Some("dev_owner_181".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(switch_err, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);

    // 7. Mid-`.await` display-protection failure MUST fail closed with `SecurityPolicyViolation`
    //    and zero writes!
    let dp_mgr = Arc::new(
        DisplayProtectionManager::new(DisplayProtectionConfig {
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: "linux".to_owned(),
            ..DisplayProtectionConfig::default()
        })
        .unwrap(),
    );
    owner_state.attach_display_protection(Arc::clone(&dp_mgr));
    let dp_for_hook = Arc::clone(&dp_mgr);
    spy.reset_counts();
    spy.set_on_get_blob_hook(move || {
        let _ = dp_for_hook.record_verification_failure(
            "main",
            "window_focused",
            "simulated display capture loss",
        );
    });
    let dp_err = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id,
            parent_folder_path: "/".to_owned(),
            folder_name: "InterruptedByDisplayLoss".to_owned(),
            device_id: Some("dev_owner_181".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(dp_err, DesktopError::SecurityPolicyViolation(_)));
    assert_eq!(spy.put_count(), 0);
    assert!(!dp_err.to_string().contains("InterruptedByDisplayLoss"));
}

#[tokio::test]
async fn iter2_regressions_trailing_dots_implicit_collisions_and_preflight_limits() {
    let (_harness, _cfg, spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    // -------------------------------------------------------------------------
    // 1. DEFECT-1: Trailing dots, space-before-dot, and outer whitespace must be
    //    rejected pre-flight on both folder creation and folder rename with zero
    //    storage writes and zero path leakage.
    // -------------------------------------------------------------------------
    spy.reset_counts();
    for bad_name in ["Reports.", "SpaceDot .", "Reports ", " Reports"] {
        let err = create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: bad_name.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for folder_name `{bad_name}`, got: {err:?}"
        );
        assert!(
            !err.to_string().contains("Reports") && !err.to_string().contains("SpaceDot"),
            "error leaked folder name: {err}"
        );
    }
    assert_eq!(spy.put_count(), 0);

    // Create `/Alpha2`, then verify renaming to `"Alpha2."` or `"Alpha2 "` fails closed.
    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Alpha2".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    spy.reset_counts();
    for bad_rename in ["Alpha2.", "Alpha2 .", "Alpha2 ", " Alpha2"] {
        let err = rename_workspace_item_inner(
            &state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                current_path: "/Alpha2".to_owned(),
                new_name: bad_rename.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for folder rename `{bad_rename}`, got: {err:?}"
        );
        assert!(!err.to_string().contains("Alpha2"));
    }
    assert_eq!(spy.put_count(), 0);

    // -------------------------------------------------------------------------
    // 2. DEFECT-2: Case-mismatched IMPLICIT ancestor folder collision must fail
    //    closed in both `create_office_document_inner` and `wiki_create_page_inner`
    //    while exact-case children and subsequent `create_workspace_folder_inner`
    //    succeed cleanly.
    //    (`/Legacy/Intro.md` was seeded by `setup_single_editor_workspace()` with
    //    `manifest.folders` not containing `/Legacy`.)
    // -------------------------------------------------------------------------
    let listing_before = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    assert!(!listing_before.folders.contains(&"/Legacy".to_owned()));
    assert!(
        listing_before
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Legacy/Intro.md")
    );

    spy.reset_counts();
    let office_case_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/legacy".to_owned(),
            title: "NewDoc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(office_case_err, DesktopError::Conflict(_)),
        "expected Conflict for case-mismatched implicit ancestor in Office create, got: {office_case_err:?}"
    );

    let wiki_case_err = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/legacy/NewPage.md".to_owned(),
            initial_content: SecretText::new("# Wrong Case".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(wiki_case_err, DesktopError::Conflict(_)),
        "expected Conflict for case-mismatched implicit ancestor in Wiki create, got: {wiki_case_err:?}"
    );
    assert_eq!(spy.put_count(), 0);

    // Exact-case Office creation and folder creation under `/Legacy` MUST both succeed!
    let exact_office = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Legacy".to_owned(),
            title: "NewDoc".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(exact_office.virtual_path, "/Legacy/NewDoc.docx");

    let sub_folder = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/Legacy".to_owned(),
            folder_name: "Sub2026".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(sub_folder.folder_path, "/Legacy/Sub2026");

    // -------------------------------------------------------------------------
    // 3. DEFECT-4A: Wiki subpage leaf promotion must reject prefix collision on
    //    `promoted_readme_path` pre-flight with `Conflict` and ZERO storage writes.
    // -------------------------------------------------------------------------
    wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PromoLeaf.md".to_owned(),
            initial_content: SecretText::new("# Promo Leaf".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PromoLeaf/Readme.md/nested.md".to_owned(),
            initial_content: SecretText::new("# Blocking Nested".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    spy.reset_counts();
    let promo_err = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/PromoLeaf.md".to_owned(),
            subpage_title: "Child".to_owned(),
            initial_content: SecretText::new("# Child".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(promo_err, DesktopError::Conflict(_)),
        "expected pre-flight Conflict on promoted_readme_path prefix collision, got: {promo_err:?}"
    );
    assert_eq!(
        spy.put_count(),
        0,
        "pre-flight collision must NOT upload blobs or mutate storage"
    );

    // -------------------------------------------------------------------------
    // 4. DEFECT-4B: Creating an Office document inside a depth-64 folder (65 total
    //    segments) must fail closed pre-flight with `InvalidInput` and ZERO storage
    //    writes, while depth-63 folder + file (64 total segments) succeeds.
    // -------------------------------------------------------------------------
    let depth_64_relative = (1..=64)
        .map(|i| format!("z{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let created_deep = create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: depth_64_relative,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        created_deep
            .folder_path
            .trim_start_matches('/')
            .split('/')
            .count(),
        64
    );

    spy.reset_counts();
    let too_deep_err = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: created_deep.folder_path.clone(),
            title: "TooDeep".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(too_deep_err, DesktopError::InvalidInput(_)),
        "expected pre-flight InvalidInput for depth-65 Office doc, got: {too_deep_err:?}"
    );
    assert_eq!(
        spy.put_count(),
        0,
        "depth-65 Office creation must fail pre-flight with zero storage writes"
    );

    // Depth-63 folder + file = 64 segments MUST succeed.
    let depth_63_folder = format!(
        "/{}",
        (1..=63)
            .map(|i| format!("z{i}"))
            .collect::<Vec<_>>()
            .join("/")
    );
    let ok_64 = create_office_document_inner(
        &state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id,
            folder_path: depth_63_folder,
            title: "Fits64".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ok_64
            .virtual_path
            .trim_start_matches('/')
            .split('/')
            .count(),
        64
    );
}

#[tokio::test]
async fn pr186_b1_zero_copy_rename_move_reopen_heals_metadata_syncs_editor_and_rotates_live_path() {
    let (harness, _cfg, _spy, state, ws_id, totp, device_id, pass, sid) =
        setup_single_editor_workspace().await;

    for folder in ["Old", "Archive"] {
        create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    }

    // 1. Create `/Old/Doc.md` (blob_1) while closed.
    let doc1 = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Old/Doc.md".to_owned(),
            initial_content: SecretText::new("# Original Draft\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 2. Zero-copy rename & move while CLOSED: `/Old/Doc.md` -> `/Old/Renamed.md` -> `/Archive/Renamed.md`.
    rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Old/Doc.md".to_owned(),
            new_name: "Renamed.md".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();
    move_workspace_item_inner(
        &state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/Old/Renamed.md".to_owned(),
            destination_folder_path: "/Archive".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    // 3. Create a BRAND-NEW unrelated file at the stale path `/Old/Doc.md` (blob_other)
    //    so any stale-path bug would clobber it!
    let replacement = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Old/Doc.md".to_owned(),
            initial_content: SecretText::new("# Replacement File\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 4. Reopen `doc1.resource_id`: MUST reconcile authoritative `(virtual_path, original_filename)`
    //    from `WorkspaceManifest` (`/Archive/Renamed.md`, `Renamed.md`), NOT stale `/Old/Doc.md`!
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
                resource_id: doc1.resource_id.clone(),
                device_id: Some(device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;
    assert_eq!(opened.document.virtual_path, "/Archive/Renamed.md");
    assert_eq!(opened.document.original_filename, "Renamed.md");
    assert_eq!(opened.buffer.virtual_path, "/Archive/Renamed.md");
    assert_eq!(opened.buffer.original_filename, "Renamed.md");

    // 5. Rename STILL-OPEN `/Archive/Renamed.md` -> `/Archive/Final.md`:
    //    MUST also synchronize `EditorRuntimeManager`'s `ActiveEditorSession` via path-sync hook!
    rename_workspace_item_inner(
        &state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Archive/Renamed.md".to_owned(),
            new_name: "Final.md".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    let synced_buf = editor.get_buffer(&state, doc_id).unwrap();
    assert_eq!(synced_buf.virtual_path, "/Archive/Final.md");
    assert_eq!(synced_buf.original_filename, "Final.md");

    // 6. Edit & save WITH key rotation (Branch A): MUST update `/Archive/Final.md` in place,
    //    leave `/Old/Doc.md` untouched at `replacement.opaque_blob_id`, produce ZERO ghost paths,
    //    and heal inner `DocumentMetadata` inside the newly rotated blob!
    editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Healed & Rotated Final\n".to_owned(),
                },
            },
        )
        .unwrap();
    harness.refresh_step_up(&state, &totp).await;
    let saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(pass)),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(saved.rotated);

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            passphrase: None,
            device_id: Some(device_id.clone()),
        })
        .await
        .unwrap();
    let final_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Archive/Final.md")
        .expect("rotated doc must live at /Archive/Final.md");
    assert_eq!(final_entry.opaque_blob_id, saved.opaque_blob_id);
    assert_ne!(
        final_entry.hydration, "missing_on_storage",
        "rotated doc must NOT be missing_on_storage"
    );

    let old_path_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Old/Doc.md")
        .expect("replacement doc at /Old/Doc.md must remain intact");
    assert_eq!(old_path_entry.opaque_blob_id, replacement.opaque_blob_id);
    assert!(
        !listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Archive/Renamed.md" || e.virtual_path == "/Old/Renamed.md")
    );

    // 7. Reopen `/Archive/Final.md` once more to verify zero `missing_on_storage` & healed metadata.
    let reopened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id,
                resource_id: doc1.resource_id,
                device_id: Some(device_id),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(reopened.document.virtual_path, "/Archive/Final.md");
    assert_eq!(reopened.document.original_filename, "Final.md");
}

#[tokio::test]
async fn pr186_h1_delete_open_file_and_folder_purges_rust_sessions_and_blocks_stale_save() {
    let (_harness, _cfg, _spy, state, ws_id, _totp, device_id, pass, sid) =
        setup_single_editor_workspace().await;

    for folder in ["Live", "LiveDir/Sub"] {
        create_workspace_folder_inner(
            &state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    }

    let note = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Live/Note.md".to_owned(),
            initial_content: SecretText::new("# Live Note\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let plan = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/LiveDir/Sub/Plan.md".to_owned(),
            initial_content: SecretText::new("# Folder Plan\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    // 1. Open `/Live/Note.md`, then delete it -> Rust MUST immediately purge session & editor buffer.
    let opened_note = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: note.resource_id.clone(),
                device_id: Some(device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let note_doc_id = opened_note.document.document_session_id;
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(editor.active_session_count(), 1);

    delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/Live/Note.md".to_owned(),
            recursive: false,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    assert_eq!(
        state.open_document_session_count(),
        0,
        "deleted open file session MUST be purged immediately from DesktopAppState"
    );
    assert_eq!(
        editor.active_session_count(),
        0,
        "deleted open file session MUST be purged immediately from EditorRuntimeManager"
    );

    // Stale save attempt MUST fail closed and NEVER resurrect `/Live/Note.md`!
    let stale_save_err = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: note_doc_id,
                passphrase: Some(SecretText::new(pass)),
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        stale_save_err,
        DesktopError::DocumentSessionNotFound(_)
    ));

    // 2. Open `/LiveDir/Sub/Plan.md`, then recursively delete `/LiveDir` -> MUST purge open session.
    let _opened_plan = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: plan.resource_id.clone(),
                device_id: Some(device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(editor.active_session_count(), 1);

    delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/LiveDir".to_owned(),
            recursive: true,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    assert_eq!(state.open_document_session_count(), 0);
    assert_eq!(editor.active_session_count(), 0);

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id,
            passphrase: None,
            device_id: Some(device_id),
        })
        .await
        .unwrap();
    assert!(
        !listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Live/Note.md")
    );
    assert!(
        !listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/LiveDir/Sub/Plan.md")
    );
}

#[tokio::test]
async fn pr186_m1_post_commit_step_up_expiry_during_recursive_delete_completes_cleanup() {
    let (harness, _cfg, spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "CleanupDir".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    for name in ["A.md", "B.md"] {
        wiki_create_page_inner(
            &state,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: format!("/CleanupDir/{name}"),
                initial_content: SecretText::new(format!("# {name}\n")),
                passphrase: None,
                device_id: Some(device_id.clone()),
                expected_session_id: Some(sid),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap();
    }

    // Advance the clock past TOTP step-up TTL (301s > 300s) right when the FIRST post-commit
    // `delete_blob` executes — after manifest commit has ALREADY succeeded.
    let clock = Arc::clone(&harness.clock);
    spy.reset_counts();
    spy.set_on_delete_blob_hook(move || {
        clock.advance_secs(301);
    });

    let del = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/CleanupDir".to_owned(),
            recursive: true,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
        },
    )
    .await
    .expect("post-commit step-up TTL expiry MUST NOT fail already-committed recursive delete");

    assert_eq!(del.deleted_file_count, 2);
    assert_eq!(del.deleted_blob_count, 2);
    assert_eq!(
        spy.delete_count(),
        3,
        "expected 1 superseded manifest blob delete + 2 deleted file blobs"
    );
}

#[tokio::test]
async fn pr186_m2_nonempty_folder_delete_reports_restricted_file_count() {
    let (_harness, _cfg, _spy, state, ws_id, _totp, device_id, _pass, sid) =
        setup_single_editor_workspace().await;

    create_workspace_folder_inner(
        &state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "TeamDir".to_owned(),
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap();

    // Normal team-pool file (no `shares:<res_id>`).
    wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/TeamDir/Normal.md".to_owned(),
            initial_content: SecretText::new("# Team Doc\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Restricted file (`restricted: true` records `shares:<res_id>` in WorkspaceManifest).
    wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/TeamDir/Secret.md".to_owned(),
            initial_content: SecretText::new("# Restricted Doc\n".to_owned()),
            passphrase: None,
            device_id: Some(device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let err = delete_workspace_item_inner(
        &state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/TeamDir".to_owned(),
            recursive: false,
            device_id: Some(device_id),
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            err,
            DesktopError::FolderNotEmpty {
                child_file_count: 2,
                child_folder_count: 0,
                restricted_file_count: 1,
            }
        ),
        "expected FolderNotEmpty with restricted_file_count=1, got: {err:?}"
    );
    let dto = err.to_ipc_dto();
    assert_eq!(dto.code, "folder_not_empty");
    assert_eq!(dto.child_file_count, Some(2));
    assert_eq!(dto.child_folder_count, Some(0));
    assert_eq!(dto.restricted_file_count, Some(1));
}

#[tokio::test]
#[allow(clippy::similar_names)]
async fn workspace_keys_and_devices_enforce_vault_step_up_continuity_display_protection_and_zero_leakage()
 {
    use axum::extract::Request as AxumRequest;
    use axum::middleware::{self, Next};
    use axum::response::Response as AxumResponse;
    use tokio::sync::Notify;
    use veil_desktop::{
        ListAccountDevicesRequest, RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest,
        list_account_devices_inner, revoke_account_device_inner, rotate_workspace_wkek_inner,
    };
    use veil_sandbox::display_capture::{
        DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureProtector,
    };

    #[derive(Default)]
    struct PrefixGateInner {
        prefix: Option<String>,
        arrived: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[derive(Clone, Default)]
    struct PrefixGate {
        inner: Arc<Mutex<PrefixGateInner>>,
    }

    impl PrefixGate {
        fn arm_prefix(&self, prefix: &str) -> (Arc<Notify>, Arc<Notify>) {
            let arrived = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let mut guard = self.inner.lock().unwrap();
            guard.prefix = Some(prefix.to_owned());
            guard.arrived = Arc::clone(&arrived);
            guard.release = Arc::clone(&release);
            (arrived, release)
        }

        async fn maybe_pause(&self, path: &str) {
            let handles = {
                let mut guard = self.inner.lock().unwrap();
                if guard.prefix.as_deref().is_some_and(|p| path.starts_with(p)) {
                    guard.prefix = None;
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

    // 1. `#[serde(deny_unknown_fields)]` MUST reject inline `passphrase` on all 3 commands.
    assert!(
        serde_json::from_str::<RotateWorkspaceWkekRequest>(
            r#"{"workspace_id":"ws_1","passphrase":"inline-secret"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ListAccountDevicesRequest>(r#"{"passphrase":"inline-secret"}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<RevokeAccountDeviceRequest>(
            r#"{"device_id":"dev_1","passphrase":"inline-secret"}"#
        )
        .is_err()
    );

    // Spawn linked veil-server wrapped with deterministic `PrefixGate` middleware.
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
    config.capability_claim_ttl_secs = 120;
    config.totp_max_attempts = 40;
    config.totp_rate_limit_window_secs = 180;
    config.require_device_pop = true;
    config.require_pq_hybrid_kem = true;

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        key_vault,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();

    let gate = PrefixGate::default();
    let gate_mw = gate.clone();
    let router =
        build_router(app_state).layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
            let gate = gate_mw.clone();
            async move {
                let path = req.uri().path().to_owned();
                gate.maybe_pause(&path).await;
                let resp: AxumResponse = next.run(req).await;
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

    let harness = Story181Harness {
        server_url: format!("http://{addr}"),
        clock,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    // Bootstrap admin with DPoP device.
    let admin_cfg = harness.work_dir.path().join("cfg_sec_admin");
    fs::create_dir_all(&admin_cfg).unwrap();
    let resp = harness
        .http
        .post(harness.url("/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
        .json(&json!({
            "username": "sec_admin@veil.test",
            "password": "SecAdminPassword!2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let mut al_in = ScriptedSecretInput::from_stdin_lines(["SecAdminPassword!2026"]);
    let _ = harness
        .run_cli(
            &admin_cfg,
            &[
                "login",
                "--email",
                "sec_admin@veil.test",
                "--password-stdin",
            ],
            &mut al_in,
        )
        .await;
    let mut at_in = ScriptedSecretInput::from_stdin_lines(["SecAdminPassword!2026"]);
    let admin_totp = harness
        .run_cli(
            &admin_cfg,
            &["totp", "enroll", "--password-stdin"],
            &mut at_in,
        )
        .await["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut ac_in =
        ScriptedSecretInput::from_stdin_lines([harness.generate_totp_code(&admin_totp)]);
    let _ = harness
        .run_cli(&admin_cfg, &["totp", "confirm", "--code-stdin"], &mut ac_in)
        .await;
    harness.advance_totp_window();
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([
        "SecAdminVault!2026".to_owned(),
        harness.generate_totp_code(&admin_totp),
    ]);
    let _ = harness
        .run_cli(
            &admin_cfg,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_sec_admin_01",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await;

    // Provision Owner Alice (2 devices) + Editor Bob (1 device).
    let alice_email = "sec_alice@veil.test";
    let alice_password = "SecAlicePassword!2026";
    let alice_passphrase = "SecAliceVaultPassphrase!2026";
    let alice_device = "dev_sec_alice_pri";
    let alice_sec_device = "dev_sec_alice_sec";
    let alice_cfg = harness.work_dir.path().join("cfg_sec_alice_secret_dir");
    fs::create_dir_all(&alice_cfg).unwrap();
    let mut r_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let alice_uid = harness
        .run_cli(
            &alice_cfg,
            &["register", "--email", alice_email, "--password-stdin"],
            &mut r_in,
        )
        .await["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut l_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &["login", "--email", alice_email, "--password-stdin"],
            &mut l_in,
        )
        .await;
    let mut te_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let alice_totp = harness
        .run_cli(
            &alice_cfg,
            &["totp", "enroll", "--password-stdin"],
            &mut te_in,
        )
        .await["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut tc_in =
        ScriptedSecretInput::from_stdin_lines([harness.generate_totp_code(&alice_totp)]);
    let _ = harness
        .run_cli(&alice_cfg, &["totp", "confirm", "--code-stdin"], &mut tc_in)
        .await;
    harness.advance_totp_window();
    let mut de_in = ScriptedSecretInput::from_stdin_lines([
        alice_passphrase.to_owned(),
        harness.generate_totp_code(&alice_totp),
    ]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "device",
                "enroll",
                "--device-id",
                alice_device,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut de_in,
        )
        .await;

    let alice_sec_cfg = harness.work_dir.path().join("cfg_sec_alice_secondary");
    fs::create_dir_all(&alice_sec_cfg).unwrap();
    harness.advance_totp_window();
    let mut sl_in = ScriptedSecretInput::from_stdin_lines([
        alice_password.to_owned(),
        harness.generate_totp_code(&alice_totp),
    ]);
    let _ = harness
        .run_cli(
            &alice_sec_cfg,
            &[
                "login",
                "--email",
                alice_email,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut sl_in,
        )
        .await;
    harness.advance_totp_window();
    let mut sde_in = ScriptedSecretInput::from_stdin_lines([
        alice_passphrase.to_owned(),
        harness.generate_totp_code(&alice_totp),
    ]);
    let _ = harness
        .run_cli(
            &alice_sec_cfg,
            &[
                "device",
                "enroll",
                "--device-id",
                alice_sec_device,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sde_in,
        )
        .await;

    // Create two workspaces (ws1 with sensitive display name, ws2 for switch_workspace continuity).
    let secret_display_name = "UltraSecretBoardMerger2026";
    let mut ws_ids = Vec::new();
    for name in [secret_display_name, "Secondary Switch Target"] {
        harness.advance_totp_window();
        let mut cw_in = ScriptedSecretInput::from_stdin_lines([
            harness.generate_totp_code(&alice_totp),
            alice_passphrase.to_owned(),
        ]);
        let ws = harness
            .run_cli(
                &alice_cfg,
                &[
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--device-id",
                    alice_device,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut cw_in,
            )
            .await["workspace_id"]
            .as_str()
            .unwrap()
            .to_owned();
        // Assign owner role via admin DPoP client.
        let store = SessionStore::new(admin_cfg.clone());
        let mut sess = store.load_for_server(&harness.server_url).unwrap();
        let admin_dev = veil_core::DeviceId::new("dev_sec_admin_01").unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new("SecAdminVault!2026"), &reg)
                .unwrap(),
        );
        let api = VeilApiClient::new(&harness.server_url)
            .unwrap()
            .with_clock(harness.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);
        harness.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(harness.generate_totp_code(&admin_totp)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &veil_core::WorkspaceId::new(&ws).unwrap(),
            &veil_core::UserId::new(&alice_uid).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        sess.purge();

        harness.advance_totp_window();
        let mut mw_in = ScriptedSecretInput::from_stdin_lines([
            harness.generate_totp_code(&alice_totp),
            alice_passphrase.to_owned(),
        ]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "workspace",
                    "mount",
                    "--workspace-id",
                    &ws,
                    "--device-id",
                    alice_device,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut mw_in,
            )
            .await;
        ws_ids.push(ws);
    }
    let ws_id = ws_ids[0].clone();
    let ws2_id = ws_ids[1].clone();

    let spy = Arc::new(SpyStorageBackend::wrap(
        NextcloudSyncBackend::new(NextcloudSyncConfig::new(
            harness
                .sync_root
                .path()
                .join(veil_storage::NEXTCLOUD_VEIL_ROOT_DIR),
        ))
        .unwrap(),
    ));
    let state = Arc::new(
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
                keystore_memory_lock_policy: MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            harness.cli_clock(),
        )
        .unwrap()
        .with_storage_backend(Arc::clone(&spy) as Arc<dyn StorageBackend>),
    );

    // Attach deterministic MockDisplayCaptureProtector (StrictFailClosed).
    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let dp_mgr = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::StrictFailClosed,
                host_platform: "windows".to_owned(),
            },
            mock_protector.clone(),
        )
        .unwrap(),
    );
    dp_mgr
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();
    state.attach_display_protection(Arc::clone(&dp_mgr));

    let forbidden_secrets = vec![
        alice_password.to_owned(),
        alice_passphrase.to_owned(),
        alice_totp.clone(),
        secret_display_name.to_owned(),
        alice_cfg.display().to_string(),
        harness.sync_root.path().display().to_string(),
        ".keystore.json".to_owned(),
    ];
    let assert_clean_error = |err: &DesktopError| {
        let display = err.to_string();
        let debug = format!("{err:?}");
        let dto_json = serde_json::to_string(&err.to_ipc_dto()).unwrap();
        for forbidden in &forbidden_secrets {
            assert!(
                !display.contains(forbidden),
                "error Display leaked forbidden `{forbidden}`: {display}"
            );
            assert!(
                !debug.contains(forbidden),
                "error Debug leaked forbidden `{forbidden}`: {debug}"
            );
            assert!(
                !dto_json.contains(forbidden),
                "IpcErrorDto leaked forbidden `{forbidden}`: {dto_json}"
            );
        }
    };

    // 2. Pre-flight: Unauthenticated fails closed on all 3 commands.
    for err in [
        rotate_workspace_wkek_inner(
            &state,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_id.clone(),
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
        list_account_devices_inner(&state, ListAccountDevicesRequest::default())
            .await
            .unwrap_err(),
        revoke_account_device_inner(
            &state,
            RevokeAccountDeviceRequest {
                device_id: alice_sec_device.to_owned(),
                root_passphrase: None,
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(matches!(err, DesktopError::NotAuthenticated(_)));
        assert_clean_error(&err);
    }

    // Login (without unlocking vault yet).
    harness.advance_totp_window();
    let login_dto = state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: Some(SecretText::new(harness.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap();
    let sid = login_dto.session_id.unwrap();

    // 3. VaultLocked on `rotate_workspace_wkek` & `revoke_account_device`, while
    //    `list_account_devices` SUCCEEDS while vault is locked!
    let list_while_locked = list_account_devices_inner(
        &state,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .expect("list_account_devices must succeed while vault is locked");
    assert_eq!(list_while_locked.devices.len(), 2);
    let list_json = serde_json::to_string(&list_while_locked).unwrap();
    for forbidden in &forbidden_secrets {
        assert!(!list_json.contains(forbidden));
    }

    // Refresh step-up so we isolate `VaultLocked` cleanly.
    harness.advance_totp_window();
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();

    let rot_locked = rotate_workspace_wkek_inner(
        &state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rot_locked, DesktopError::VaultLocked(_)));
    assert_clean_error(&rot_locked);

    let rev_locked = revoke_account_device_inner(
        &state,
        RevokeAccountDeviceRequest {
            device_id: alice_sec_device.to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rev_locked, DesktopError::VaultLocked(_)));
    assert_clean_error(&rev_locked);

    // Unlock vault in RAM.
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(alice_device.to_owned()),
        })
        .await
        .unwrap();

    // 4. `expected_session_id` mismatch fails closed with `SessionLocked` on all 3 commands.
    let wrong_sid = uuid::Uuid::new_v4();
    for err in [
        rotate_workspace_wkek_inner(
            &state,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_id.clone(),
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: None,
                expected_session_id: Some(wrong_sid),
            },
        )
        .await
        .unwrap_err(),
        list_account_devices_inner(
            &state,
            ListAccountDevicesRequest {
                expected_session_id: Some(wrong_sid),
            },
        )
        .await
        .unwrap_err(),
        revoke_account_device_inner(
            &state,
            RevokeAccountDeviceRequest {
                device_id: alice_sec_device.to_owned(),
                root_passphrase: None,
                expected_session_id: Some(wrong_sid),
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(matches!(err, DesktopError::SessionLocked(_)));
        assert_clean_error(&err);
    }

    // 5. Expired TOTP step-up -> `TotpRequired` on rotate & revoke, while `list_account_devices`
    //    still SUCCEEDS!
    harness.clock.advance_secs(305);
    let list_expired_stepup = list_account_devices_inner(
        &state,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid),
        },
    )
    .await
    .expect("list_account_devices must succeed even after step-up TTL expires");
    assert_eq!(list_expired_stepup.devices.len(), 2);

    let rot_stepup = rotate_workspace_wkek_inner(
        &state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rot_stepup, DesktopError::TotpRequired(_)));
    assert_clean_error(&rot_stepup);

    let rev_stepup = revoke_account_device_inner(
        &state,
        RevokeAccountDeviceRequest {
            device_id: alice_sec_device.to_owned(),
            root_passphrase: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rev_stepup, DesktopError::TotpRequired(_)));
    assert_clean_error(&rev_stepup);

    // Refresh step-up for mid-`.await` continuity matrix.
    harness.advance_totp_window();
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();

    // 6a. Deterministic mid-`.await` `switch_workspace` during `rotate_workspace_wkek` (storage hook).
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let state_sw = Arc::clone(&state);
    let sync_sw = Arc::clone(&sync_mgr);
    let ws2_sw = ws2_id.clone();
    spy.reset_counts();
    spy.set_on_get_blob_hook(move || {
        let _ = sync_sw.switch_workspace(
            &state_sw,
            SwitchWorkspaceRequest {
                target_workspace_id: Some(ws2_sw),
            },
        );
    });
    let sw_err = rotate_workspace_wkek_inner(
        &state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(sw_err, DesktopError::SessionLocked(_)),
        "mid-.await workspace switch must abort rotate_workspace_wkek with SessionLocked, got: {sw_err:?}"
    );
    assert_eq!(spy.put_count(), 0);
    assert_clean_error(&sw_err);

    // 6b. Deterministic mid-`.await` ACTIVE display-protection failure during `rotate_workspace_wkek`.
    spy.reset_counts();
    let (arrived_dp_active, release_dp_active) = gate.arm_prefix("/v1/policies/");
    let state_dp_a = Arc::clone(&state);
    let ws_dp_a = ws_id.clone();
    let task_dp_a = tokio::spawn(async move {
        rotate_workspace_wkek_inner(
            &state_dp_a,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_dp_a,
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    arrived_dp_active.notified().await;
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(
        dp_mgr
            .verify_synthetic_query("main", "win32", "periodic_audit")
            .is_err()
    );
    release_dp_active.notify_one();
    let dp_active_err = task_dp_a.await.unwrap().unwrap_err();
    assert!(
        matches!(dp_active_err, DesktopError::SecurityPolicyViolation(_)),
        "active mid-.await display protection failure must fail closed, got: {dp_active_err:?}"
    );
    assert_eq!(spy.put_count(), 0);
    assert_clean_error(&dp_active_err);

    // Restore protection for 6c.
    dp_mgr
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .unwrap();

    // 6c. Deterministic mid-`.await` TRANSIENT display-protection failure + immediate recovery
    //     (`failure_epoch` bumped!) during `rotate_workspace_wkek` -> MUST STILL fail closed!
    spy.reset_counts();
    let (arrived_dp_trans, release_dp_trans) = gate.arm_prefix("/v1/policies/");
    let state_dp_t = Arc::clone(&state);
    let ws_dp_t = ws_id.clone();
    let task_dp_t = tokio::spawn(async move {
        rotate_workspace_wkek_inner(
            &state_dp_t,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_dp_t,
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    arrived_dp_trans.notified().await;
    let epoch_before = dp_mgr.failure_epoch();
    mock_protector.queue_apply_result(Err("transient DWM glitch".to_owned()));
    assert!(
        dp_mgr
            .protect_synthetic("main", "win32", "window_focused", Ok(()))
            .is_err()
    );
    dp_mgr
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .unwrap();
    assert!(dp_mgr.failure_epoch() > epoch_before);
    release_dp_trans.notify_one();
    let dp_trans_err = task_dp_t.await.unwrap().unwrap_err();
    assert!(
        matches!(dp_trans_err, DesktopError::SecurityPolicyViolation(_)),
        "transient display protection failure (failure_epoch bump) must fail closed, got: {dp_trans_err:?}"
    );
    assert_eq!(spy.put_count(), 0);
    assert_clean_error(&dp_trans_err);

    // 6d. Deterministic mid-`.await` transient display-protection failure during `revoke_account_device`.
    let (arrived_rev_dp, release_rev_dp) = gate.arm_prefix("/v1/devices/");
    let state_rev_dp = Arc::clone(&state);
    let task_rev_dp = tokio::spawn(async move {
        revoke_account_device_inner(
            &state_rev_dp,
            RevokeAccountDeviceRequest {
                device_id: alice_sec_device.to_owned(),
                root_passphrase: None,
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    arrived_rev_dp.notified().await;
    mock_protector.queue_apply_result(Err("transient revoke glitch".to_owned()));
    assert!(
        dp_mgr
            .protect_synthetic("main", "win32", "window_focused", Ok(()))
            .is_err()
    );
    dp_mgr
        .protect_synthetic("main", "win32", "ipc_verify", Ok(()))
        .unwrap();
    release_rev_dp.notify_one();
    let rev_dp_err = task_rev_dp.await.unwrap().unwrap_err();
    assert!(
        matches!(rev_dp_err, DesktopError::SecurityPolicyViolation(_)),
        "transient display protection failure during revoke must fail closed, got: {rev_dp_err:?}"
    );
    assert_clean_error(&rev_dp_err);

    // 6e. Deterministic mid-`.await` `lock_session()` during `list_account_devices`.
    let (arrived_list_lock, release_list_lock) = gate.arm_prefix("/v1/devices");
    let state_list_lock = Arc::clone(&state);
    let task_list_lock = tokio::spawn(async move {
        list_account_devices_inner(
            &state_list_lock,
            ListAccountDevicesRequest {
                expected_session_id: Some(sid),
            },
        )
        .await
    });
    arrived_list_lock.notified().await;
    let _ = state.lock_session();
    release_list_lock.notify_one();
    let list_lock_err = task_list_lock.await.unwrap().unwrap_err();
    assert!(
        matches!(list_lock_err, DesktopError::SessionLocked(_)),
        "mid-.await lock_session must abort list_account_devices with SessionLocked, got: {list_lock_err:?}"
    );
    assert_clean_error(&list_lock_err);
}

#[tokio::test]
#[allow(clippy::similar_names)]
async fn story_183_iter2_self_revocation_races_and_device_directory_user_id_isolation() {
    use axum::body::{Body, to_bytes};
    use axum::extract::Request as AxumRequest;
    use axum::http::header::CONTENT_LENGTH;
    use axum::middleware::{self, Next};
    use axum::response::Response as AxumResponse;
    use tokio::sync::Notify;
    use veil_desktop::{
        ListAccountDevicesRequest, RevokeAccountDeviceRequest, list_account_devices_inner,
        revoke_account_device_inner,
    };
    use veil_sandbox::display_capture::{DisplayCaptureMode, MockDisplayCaptureProtector};

    #[derive(Default)]
    struct InterceptGateInner {
        post_response_prefix: Option<String>,
        arrived: Arc<Notify>,
        release: Arc<Notify>,
        inject_foreign_user_id: Option<String>,
    }

    #[derive(Clone, Default)]
    struct InterceptGate {
        inner: Arc<Mutex<InterceptGateInner>>,
    }

    impl InterceptGate {
        fn arm_post_response_prefix(&self, prefix: &str) -> (Arc<Notify>, Arc<Notify>) {
            let arrived = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let mut guard = self.inner.lock().unwrap();
            guard.post_response_prefix = Some(prefix.to_owned());
            guard.arrived = Arc::clone(&arrived);
            guard.release = Arc::clone(&release);
            (arrived, release)
        }

        fn arm_foreign_device_injection(&self, foreign_user_id: &str) {
            let mut guard = self.inner.lock().unwrap();
            guard.inject_foreign_user_id = Some(foreign_user_id.to_owned());
        }

        fn take_foreign_device_injection(&self, path: &str) -> Option<String> {
            let mut guard = self.inner.lock().unwrap();
            if path == "/v1/devices" {
                guard.inject_foreign_user_id.take()
            } else {
                None
            }
        }

        async fn maybe_pause_after_response(&self, path: &str) {
            let handles = {
                let mut guard = self.inner.lock().unwrap();
                if guard
                    .post_response_prefix
                    .as_deref()
                    .is_some_and(|p| path.starts_with(p))
                {
                    guard.post_response_prefix = None;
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

    // Spawn real in-memory veil-server wrapped with post-response pause & response-tamper middleware.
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
    config.capability_claim_ttl_secs = 120;
    config.totp_max_attempts = 40;
    config.totp_rate_limit_window_secs = 180;
    config.require_device_pop = true;
    config.require_pq_hybrid_kem = true;

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        key_vault,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();

    let gate = InterceptGate::default();
    let gate_mw = gate.clone();
    let router =
        build_router(app_state).layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
            let gate = gate_mw.clone();
            async move {
                let path = req.uri().path().to_owned();
                let resp: AxumResponse = next.run(req).await;
                let resp = if let Some(foreign_uid) = gate.take_foreign_device_injection(&path) {
                    let (mut parts, body) = resp.into_parts();
                    let raw = to_bytes(body, 1024 * 1024).await.unwrap();
                    let mut payload: Value = serde_json::from_slice(&raw).unwrap();
                    let template = payload["devices"][0].clone();
                    let mut injected = template;
                    injected["device_id"] = json!("dev_foreign_injected_999");
                    injected["user_id"] = json!(foreign_uid);
                    payload["devices"].as_array_mut().unwrap().push(injected);
                    let updated = serde_json::to_vec(&payload).unwrap();
                    parts.headers.remove(CONTENT_LENGTH);
                    AxumResponse::from_parts(parts, Body::from(updated))
                } else {
                    resp
                };
                gate.maybe_pause_after_response(&path).await;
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

    let harness = Story181Harness {
        server_url: format!("http://{addr}"),
        clock,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    // Bootstrap admin & enroll admin DPoP device so we can assign Alice workspace owner role.
    let admin_cfg = harness.work_dir.path().join("cfg_iter2_admin");
    fs::create_dir_all(&admin_cfg).unwrap();
    let resp = harness
        .http
        .post(harness.url("/v1/admin/bootstrap"))
        .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
        .json(&json!({
            "username": "iter2_admin@veil.test",
            "password": "Iter2AdminPassword!2026"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let mut al_in = ScriptedSecretInput::from_stdin_lines(["Iter2AdminPassword!2026"]);
    let _ = harness
        .run_cli(
            &admin_cfg,
            &[
                "login",
                "--email",
                "iter2_admin@veil.test",
                "--password-stdin",
            ],
            &mut al_in,
        )
        .await;
    let mut at_in = ScriptedSecretInput::from_stdin_lines(["Iter2AdminPassword!2026"]);
    let admin_totp = harness
        .run_cli(
            &admin_cfg,
            &["totp", "enroll", "--password-stdin"],
            &mut at_in,
        )
        .await["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut ac_in =
        ScriptedSecretInput::from_stdin_lines([harness.generate_totp_code(&admin_totp)]);
    let _ = harness
        .run_cli(&admin_cfg, &["totp", "confirm", "--code-stdin"], &mut ac_in)
        .await;
    harness.advance_totp_window();
    let mut ad_in = ScriptedSecretInput::from_stdin_lines([
        "Iter2AdminVault!2026".to_owned(),
        harness.generate_totp_code(&admin_totp),
    ]);
    let _ = harness
        .run_cli(
            &admin_cfg,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_iter2_admin_01",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut ad_in,
        )
        .await;

    // Provision Alice with 4 enrolled PQ devices in the SAME `alice_cfg` so desktop
    // `unlock_vault` can switch between them in RAM.
    let alice_email = "iter2_alice@veil.test";
    let alice_password = "Iter2AlicePassword!2026";
    let alice_passphrase = "Iter2AliceVaultPassphrase!2026";
    let dev_a = "dev_iter2_alice_a";
    let dev_b = "dev_iter2_alice_b";
    let dev_c = "dev_iter2_alice_c";
    let dev_d = "dev_iter2_alice_d";
    let alice_cfg = harness.work_dir.path().join("cfg_iter2_alice");
    fs::create_dir_all(&alice_cfg).unwrap();

    let mut r_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let alice_uid = harness
        .run_cli(
            &alice_cfg,
            &["register", "--email", alice_email, "--password-stdin"],
            &mut r_in,
        )
        .await["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut l_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &["login", "--email", alice_email, "--password-stdin"],
            &mut l_in,
        )
        .await;
    let mut te_in = ScriptedSecretInput::from_stdin_lines([alice_password]);
    let alice_totp = harness
        .run_cli(
            &alice_cfg,
            &["totp", "enroll", "--password-stdin"],
            &mut te_in,
        )
        .await["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut tc_in =
        ScriptedSecretInput::from_stdin_lines([harness.generate_totp_code(&alice_totp)]);
    let _ = harness
        .run_cli(&alice_cfg, &["totp", "confirm", "--code-stdin"], &mut tc_in)
        .await;

    for (idx, dev_id) in [dev_a, dev_b, dev_c, dev_d].into_iter().enumerate() {
        if idx > 0 {
            harness.advance_totp_window();
            let mut relogin_in = ScriptedSecretInput::from_stdin_lines([
                alice_password.to_owned(),
                harness.generate_totp_code(&alice_totp),
            ]);
            let _ = harness
                .run_cli(
                    &alice_cfg,
                    &[
                        "login",
                        "--email",
                        alice_email,
                        "--password-stdin",
                        "--totp-stdin",
                    ],
                    &mut relogin_in,
                )
                .await;
        }
        harness.advance_totp_window();
        let mut de_in = ScriptedSecretInput::from_stdin_lines([
            alice_passphrase.to_owned(),
            harness.generate_totp_code(&alice_totp),
        ]);
        let _ = harness
            .run_cli(
                &alice_cfg,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    dev_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut de_in,
            )
            .await;
    }

    // Re-login so the CLI session is unbound before `workspace create --device-id dev_a`.
    harness.advance_totp_window();
    let mut cw_login_in = ScriptedSecretInput::from_stdin_lines([
        alice_password.to_owned(),
        harness.generate_totp_code(&alice_totp),
    ]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "login",
                "--email",
                alice_email,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut cw_login_in,
        )
        .await;

    // Create & mount a workspace so Defect 1 also proves active open documents are purged.
    harness.advance_totp_window();
    let mut cw_in = ScriptedSecretInput::from_stdin_lines([
        harness.generate_totp_code(&alice_totp),
        alice_passphrase.to_owned(),
    ]);
    let ws_id = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "create",
                "--name",
                "Iter2 Race Workspace",
                "--device-id",
                dev_a,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut cw_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let store = SessionStore::new(admin_cfg.clone());
        let mut sess = store.load_for_server(&harness.server_url).unwrap();
        let admin_dev = veil_core::DeviceId::new("dev_iter2_admin_01").unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new("Iter2AdminVault!2026"), &reg)
                .unwrap(),
        );
        let api = VeilApiClient::new(&harness.server_url)
            .unwrap()
            .with_clock(harness.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);
        harness.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(harness.generate_totp_code(&admin_totp)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &veil_core::WorkspaceId::new(&ws_id).unwrap(),
            &veil_core::UserId::new(&alice_uid).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        sess.purge();
    }
    harness.advance_totp_window();
    let mut mw_in = ScriptedSecretInput::from_stdin_lines([
        harness.generate_totp_code(&alice_totp),
        alice_passphrase.to_owned(),
    ]);
    let _ = harness
        .run_cli(
            &alice_cfg,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--device-id",
                dev_a,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mw_in,
        )
        .await;

    let state = Arc::new(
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
                keystore_memory_lock_policy: MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            harness.cli_clock(),
        )
        .unwrap(),
    );
    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let dp_mgr = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::StrictFailClosed,
                host_platform: "windows".to_owned(),
            },
            mock_protector,
        )
        .unwrap(),
    );
    dp_mgr
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();
    state.attach_display_protection(dp_mgr);

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    // Login Alice & unlock `dev_a`.
    harness.advance_totp_window();
    let sid1 = state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: Some(SecretText::new(harness.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap()
        .session_id
        .unwrap();
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(dev_a.to_owned()),
        })
        .await
        .unwrap();

    // -----------------------------------------------------------------------
    // Defect 3 Regression: Cross-account device injection in `list_account_devices`
    // -----------------------------------------------------------------------
    let clean_devices = list_account_devices_inner(
        &state,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid1),
        },
    )
    .await
    .unwrap();
    assert_eq!(clean_devices.devices.len(), 4);

    gate.arm_foreign_device_injection("usr_foreign_account_999");
    let foreign_err = list_account_devices_inner(
        &state,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid1),
        },
    )
    .await
    .unwrap_err();
    match &foreign_err {
        DesktopError::SecurityPolicyViolation(msg) => {
            assert!(
                msg.contains("different account"),
                "expected cross-account rejection message, got: {msg}"
            );
            assert!(
                !msg.contains("usr_foreign_account_999"),
                "error message must not echo foreign user_id: {msg}"
            );
        }
        other => {
            panic!("expected SecurityPolicyViolation on foreign device injection, got: {other:?}")
        }
    }

    // -----------------------------------------------------------------------
    // Defect 1 Regression: Mid-`.await` `unlock_vault(dev_b)` race during
    // `revoke_account_device(dev_b)` while `dev_a` was originally unlocked.
    // -----------------------------------------------------------------------
    harness.advance_totp_window();
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();
    let created_page = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/RaceGuardNote.md".to_owned(),
            initial_content: SecretText::new("# Confidential\n".to_owned()),
            passphrase: None,
            device_id: Some(dev_a.to_owned()),
            expected_session_id: Some(sid1),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let _opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: created_page.resource_id.clone(),
                device_id: Some(dev_a.to_owned()),
                passphrase: None,
                expected_session_id: Some(sid1),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(editor.active_session_count(), 1);

    // Pause AFTER server commits `POST /v1/devices/dev_b/revoke` with 200 OK.
    let (arrived_d1, release_d1) =
        gate.arm_post_response_prefix(&format!("/v1/devices/{dev_b}/revoke"));
    let state_d1 = Arc::clone(&state);
    let task_d1 = tokio::spawn(async move {
        revoke_account_device_inner(
            &state_d1,
            RevokeAccountDeviceRequest {
                device_id: dev_b.to_owned(),
                root_passphrase: None,
                expected_session_id: Some(sid1),
            },
        )
        .await
    });
    arrived_d1.notified().await;

    // Mid-flight race: install `dev_b` (the target being revoked) as live `unlocked_vault`
    // and `active_device_id` under the SAME `session_id`!
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(dev_b.to_owned()),
        })
        .await
        .unwrap();
    let mid_snap = state.session_state();
    assert_eq!(mid_snap.status, SessionLifecycleStatus::Authenticated);
    assert!(mid_snap.vault_unlocked);
    assert_eq!(mid_snap.active_device_id.as_deref(), Some(dev_b));

    // Release 200 OK -> atomic post-await check MUST detect `dev_b` in live slot, purge
    // RAM vault + active documents, transition to `Unauthenticated`, and report
    // `revoked_current_device == true`.
    release_d1.notify_one();
    let d1_resp = task_d1
        .await
        .unwrap()
        .expect("mid-flight unlock_vault(target) race must succeed and purge revoked device");
    assert_eq!(d1_resp.device_id, dev_b);
    assert!(
        d1_resp.revoked_current_device,
        "revoked_current_device must be true when target device was unlocked mid-flight"
    );
    let after_d1 = state.session_state();
    assert_eq!(after_d1.status, SessionLifecycleStatus::Unauthenticated);
    assert!(!after_d1.vault_unlocked);
    assert!(after_d1.active_device_id.is_none());
    assert_eq!(state.open_document_session_count(), 0);
    assert_eq!(editor.active_session_count(), 0);

    // -----------------------------------------------------------------------
    // Defect 2A Regression: Mid-`.await` access-token expiry during self-revocation
    // MUST transition to `Unauthenticated` (never stranded in `Locked` with revoked device).
    // -----------------------------------------------------------------------
    harness.advance_totp_window();
    let sid2 = state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: Some(SecretText::new(harness.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap()
        .session_id
        .unwrap();
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(dev_c.to_owned()),
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();

    let (arrived_d2a, release_d2a) =
        gate.arm_post_response_prefix(&format!("/v1/devices/{dev_c}/revoke"));
    let state_d2a = Arc::clone(&state);
    let task_d2a = tokio::spawn(async move {
        revoke_account_device_inner(
            &state_d2a,
            RevokeAccountDeviceRequest {
                device_id: dev_c.to_owned(),
                root_passphrase: None,
                expected_session_id: Some(sid2),
            },
        )
        .await
    });
    arrived_d2a.notified().await;
    // Server has already committed revocation with 200 OK; advance clock past access_expires_at.
    harness.clock.advance_secs(3700);
    release_d2a.notify_one();

    let d2a_err = task_d2a.await.unwrap().unwrap_err();
    assert!(
        matches!(d2a_err, DesktopError::SessionLocked(_)),
        "mid-flight access-token expiry must propagate SessionLocked, got: {d2a_err:?}"
    );
    let after_d2a = state.session_state();
    assert_eq!(
        after_d2a.status,
        SessionLifecycleStatus::Unauthenticated,
        "expired self-revocation must NOT remain stranded in Locked"
    );
    assert!(!after_d2a.vault_unlocked);
    assert!(
        after_d2a.active_device_id.is_none(),
        "revoked active_device_id must be cleared after mid-flight expiry"
    );
    assert_eq!(state.open_document_session_count(), 0);

    // -----------------------------------------------------------------------
    // Defect 2B Regression: Concurrent `lock_session()` during self-revocation
    // MUST transition `Locked { active_device_id: Some(dev_d) }` -> `Unauthenticated`.
    // -----------------------------------------------------------------------
    harness.advance_totp_window();
    let sid3 = state
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password.to_owned()),
            totp_code: Some(SecretText::new(harness.generate_totp_code(&alice_totp))),
        })
        .await
        .unwrap()
        .session_id
        .unwrap();
    let _ = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice_passphrase.to_owned()),
            device_id: Some(dev_d.to_owned()),
        })
        .await
        .unwrap();
    harness.advance_totp_window();
    let _ = state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(harness.generate_totp_code(&alice_totp)),
        })
        .await
        .unwrap();

    let (arrived_d2b, release_d2b) =
        gate.arm_post_response_prefix(&format!("/v1/devices/{dev_d}/revoke"));
    let state_d2b = Arc::clone(&state);
    let task_d2b = tokio::spawn(async move {
        revoke_account_device_inner(
            &state_d2b,
            RevokeAccountDeviceRequest {
                device_id: dev_d.to_owned(),
                root_passphrase: None,
                expected_session_id: Some(sid3),
            },
        )
        .await
    });
    arrived_d2b.notified().await;
    // Concurrently lock the session while revocation 200 OK is in flight.
    let _ = state.lock_session();
    let locked_mid = state.session_state();
    assert_eq!(locked_mid.status, SessionLifecycleStatus::Locked);
    assert_eq!(locked_mid.active_device_id.as_deref(), Some(dev_d));
    release_d2b.notify_one();

    let d2b_err = task_d2b.await.unwrap().unwrap_err();
    assert!(
        matches!(d2b_err, DesktopError::SessionLocked(_)),
        "concurrent lock_session during self-revocation must propagate SessionLocked, got: {d2b_err:?}"
    );
    let after_d2b = state.session_state();
    assert_eq!(
        after_d2b.status,
        SessionLifecycleStatus::Unauthenticated,
        "concurrent lock_session during self-revocation must clear Locked -> Unauthenticated"
    );
    assert!(!after_d2b.vault_unlocked);
    assert!(
        after_d2b.active_device_id.is_none(),
        "revoked active_device_id must be cleared after concurrent lock_session"
    );
    assert_eq!(state.open_document_session_count(), 0);
}
