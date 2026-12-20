//! Opaque-Box End-to-End Test Suite for GitHub Story #181:
//! First-Class Nested Folders & Folder/File Management (Create, Rename, Move, Delete)
//! in Veil Desktop.
//!
//! Covers all 4 E2E tiers across `veil-crypto` and `veil-desktop` over a real in-memory
//! `veil-server` + `InMemoryBlobStore` + `DesktopAppState` + `EditorIoService` stack:
//! - Tier 1 (6 tests): Happy-path coverage of every Story #181 capability.
//! - Tier 2 (7 tests): Boundary, adversarial input, collision, cycle, non-empty/shared-blob/
//!   cleanup-failure, security gate, and `DoS` budget edge cases.
//! - Tier 3 (2 tests): Cross-feature pairwise interactions (open document save continuity
//!   across ancestor rename/move/delete; optimistic concurrency `WriteCondition::IfMatch` retries).
//! - Tier 4 (3 tests): Real-world end-to-end application workflows (Q4 Finance Board Package,
//!   Legal Discovery with read-only auditor, Engineering multi-client concurrent reorganization).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
    CipherSuite, EncryptedWorkspaceManifest, KdfParams, MAX_FOLDER_PATH_SEGMENTS,
    MAX_FOLDER_SEGMENT_BYTES, MAX_WORKSPACE_MANIFEST_FOLDERS, ManifestItemKind,
    ManifestMutationError, MemoryLockPolicy, OpaqueBlobName, PayloadKey, PurgeRegistry,
    WORKSPACE_MANIFEST_SCHEMA_VERSION, WorkspaceId as CryptoWsId, WorkspaceManifest,
    WrappedWorkspaceKeyLink, decrypt_bytes, encrypt_bytes, generate_symmetric_key,
    validate_folder_path, validate_folder_segment,
};
use veil_desktop::workspace_browser::try_build_workspace_tree_with_limits;
use veil_desktop::{
    BrowseWorkspaceRequest, ChannelSyncEventSink, CreateOfficeDocumentRequest,
    CreateWikiPageRequest, CreateWorkspaceFolderRequest, DeleteWorkspaceItemRequest,
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DisplayProtectionConfig,
    DisplayProtectionEnforcement, DisplayProtectionManager, EditableDocumentContent,
    EditorApplyEditRequest, EditorEditOperation, EditorIoCloseRequest, EditorIoOpenRequest,
    EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest, ListWorkspaceEntriesRequest,
    LoginRequest, MoveWorkspaceItemRequest, OfficeDocumentFormat, RenameWorkspaceItemRequest,
    SessionLifecycleStatus, SwitchWorkspaceRequest, SyncStatusKind, UnlockVaultRequest,
    VerifyTotpRequest, WorkspaceEntriesDto, WorkspaceEntryDto, WorkspaceItemKind,
    WorkspaceSyncManager, WorkspaceSyncSnapshotDto, WorkspaceTreeNodeDto,
    create_office_document_inner, create_workspace_folder_inner, delete_workspace_item_inner,
    move_workspace_item_inner, rename_workspace_item_inner, wiki_create_page_inner,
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

const E2E_BOOTSTRAP_SECRET: &str = "veil-story-181-e2e-bootstrap-2026";
const E2E_AAD_CONTEXT: &[u8] = b"veil.story181.e2e.manifest.v1";

type StorageHook = Box<dyn FnOnce() + Send>;
type AsyncStorageHook = BoxFuture<'static, ()>;

struct ConflictHookGuard<'a>(&'a AtomicBool);

impl Drop for ConflictHookGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Intercepting storage wrapper over `InMemoryBlobStore` enabling deterministic testing of
/// post-commit blob deletion ordering, `put_blob_atomic` & `delete_blob` failure tolerance,
/// genuine `WriteCondition::IfMatch` CAS retries, and mid-`.await` continuity interruptions.
struct E2eStorageSpy<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    deleted_blob_ids: Mutex<Vec<String>>,
    op_log: Mutex<Vec<(&'static str, String)>>,
    inject_if_match_conflicts: AtomicUsize,
    in_conflict_hook: AtomicBool,
    fail_put_blob: AtomicBool,
    fail_delete_blob: AtomicBool,
    on_get_blob: Mutex<Option<StorageHook>>,
    on_conflicts: Mutex<VecDeque<AsyncStorageHook>>,
}

impl<B: StorageBackend> E2eStorageSpy<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            deleted_blob_ids: Mutex::new(Vec::new()),
            op_log: Mutex::new(Vec::new()),
            inject_if_match_conflicts: AtomicUsize::new(0),
            in_conflict_hook: AtomicBool::new(false),
            fail_put_blob: AtomicBool::new(false),
            fail_delete_blob: AtomicBool::new(false),
            on_get_blob: Mutex::new(None),
            on_conflicts: Mutex::new(VecDeque::new()),
        }
    }

    fn inject_conflicts(&self, count: usize) {
        self.inject_if_match_conflicts
            .store(count, Ordering::SeqCst);
    }

    fn set_fail_put_blob(&self, fail: bool) {
        self.fail_put_blob.store(fail, Ordering::SeqCst);
    }

    fn set_fail_delete_blob(&self, fail: bool) {
        self.fail_delete_blob.store(fail, Ordering::SeqCst);
    }

    fn on_next_get_blob(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_get_blob.lock().unwrap() = Some(Box::new(hook));
    }

    fn on_next_conflict<Fut>(&self, fut: Fut)
    where
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        self.on_conflicts.lock().unwrap().push_back(Box::pin(fut));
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

    fn op_log(&self) -> Vec<(&'static str, String)> {
        self.op_log.lock().unwrap().clone()
    }

    fn reset_metrics(&self) {
        self.put_calls.store(0, Ordering::SeqCst);
        self.delete_calls.store(0, Ordering::SeqCst);
        self.deleted_blob_ids.lock().unwrap().clear();
        self.op_log.lock().unwrap().clear();
        self.on_conflicts.lock().unwrap().clear();
        self.inject_if_match_conflicts.store(0, Ordering::SeqCst);
    }
}

impl<B: StorageBackend + Send + Sync> StorageBackend for E2eStorageSpy<B> {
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
        let hook = self.on_get_blob.lock().unwrap().take();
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
        self.op_log
            .lock()
            .unwrap()
            .push(("put", address.blob_id.as_str().to_owned()));
        if self.fail_put_blob.load(Ordering::SeqCst) {
            return Box::pin(async move {
                Err(StorageError::BackendUnavailable(
                    "simulated storage put_blob_atomic failure".to_owned(),
                ))
            });
        }
        if matches!(
            condition,
            WriteCondition::IfMatch(_) | WriteCondition::IfNotExists
        ) && !self.in_conflict_hook.load(Ordering::SeqCst)
        {
            let current = self.inject_if_match_conflicts.load(Ordering::SeqCst);
            if current > 0
                && self
                    .inject_if_match_conflicts
                    .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                let hook = self.on_conflicts.lock().unwrap().pop_front();
                return Box::pin(async move {
                    if let Some(fut) = hook {
                        self.in_conflict_hook.store(true, Ordering::SeqCst);
                        let guard = ConflictHookGuard(&self.in_conflict_hook);
                        fut.await;
                        drop(guard);
                        // Forward attempt to real `InMemoryBlobStore` so the real ETag mismatch
                        // produces a genuine `StorageError::Conflict`.
                        return self.inner.put_blob_atomic(address, stream, condition).await;
                    }
                    Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                        expected: Some("stale-etag".to_owned()),
                        actual: Some("concurrent-etag".to_owned()),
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
        self.op_log
            .lock()
            .unwrap()
            .push(("delete", address.blob_id.as_str().to_owned()));
        if self.fail_delete_blob.load(Ordering::SeqCst) {
            return Box::pin(async move {
                Err(StorageError::BackendUnavailable(
                    "simulated transient storage delete failure".to_owned(),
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

struct AdminSession {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct E2eServerEnv {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl E2eServerEnv {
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
        config.admin_bootstrap_token = Some(SecretString::new(E2E_BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 50;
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

    fn totp_code(&self, secret_base32: &str) -> String {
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
            "story181-e2e".to_owned(),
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

    async fn bootstrap_admin(&self) -> AdminSession {
        let email = "admin@e2e.veil.test";
        let password = "AdminE2eBootstrapPassword!99";
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, E2E_BOOTSTRAP_SECRET)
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
        let code = self.totp_code(&totp_secret);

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

        AdminSession {
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn assign_role(
        &self,
        admin: &mut AdminSession,
        workspace_id: &str,
        user_id: &str,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.totp_code(&admin.totp_secret);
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

        let confirm_code = self.totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        let _ = self
            .run_cli(
                config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.totp_code(&totp_secret);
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
        let code = self.totp_code(totp_secret);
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

    async fn seed_file_via_cli(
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
            .join(format!("e2e_seed_{}.md", uuid::Uuid::new_v4()));
        fs::write(&local_path, content).unwrap();
        self.advance_totp_window();
        let code = self.totp_code(totp_secret);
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

    async fn grant_workspace_manifest_access(
        &self,
        owner_cfg: &Path,
        owner_totp: &str,
        owner_pass: &str,
        workspace_id: &str,
        recipient_user_id: &str,
    ) {
        self.advance_totp_window();
        let code = self.totp_code(owner_totp);
        let mut input = ScriptedSecretInput::from_stdin_lines([owner_pass.to_owned(), code]);
        let _ = self
            .run_cli(
                owner_cfg,
                &[
                    "share",
                    "--workspace-id",
                    workspace_id,
                    "--resource-id",
                    veil_core::WORKSPACE_MANIFEST_RESOURCE_ID,
                    "--recipient-user",
                    recipient_user_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut input,
            )
            .await;
    }

    async fn import_sync_root_to_memory(&self, workspace_id: &str, store: &InMemoryBlobStore) {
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

    async fn login_and_unlock(
        &self,
        state: &DesktopAppState,
        email: &str,
        password: &str,
        totp_secret: &str,
        device_id: &str,
        passphrase: &str,
    ) -> uuid::Uuid {
        self.advance_totp_window();
        let code = self.totp_code(totp_secret);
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
        let code = self.totp_code(totp_secret);
        let _ = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
    }
}

struct EditorFixture {
    env: E2eServerEnv,
    cfg: TempDir,
    spy: Arc<E2eStorageSpy<InMemoryBlobStore>>,
    state: Arc<DesktopAppState>,
    ws_id: String,
    totp: String,
    device_id: String,
    passphrase: String,
    session_id: uuid::Uuid,
}

async fn setup_editor_fixture(seed_path: &str, seed_body: &[u8]) -> EditorFixture {
    let env = E2eServerEnv::spawn().await;
    let mut admin = env.bootstrap_admin().await;

    let cfg = tempfile::tempdir().unwrap();
    let email = "editor@e2e.veil.test";
    let password = "EditorE2ePassword!2026";
    let device_id = "dev_e2e_editor";
    let passphrase = "EditorVaultPassphrase!2026";
    let (uid, totp) = env
        .provision_user(cfg.path(), email, password, device_id, passphrase)
        .await;

    let ws_id = env
        .create_workspace(cfg.path(), &totp, passphrase, "Story 181 E2E Workspace")
        .await;
    env.assign_role(&mut admin, &ws_id, &uid, "owner").await;

    env.seed_file_via_cli(cfg.path(), &totp, passphrase, &ws_id, seed_path, seed_body)
        .await;

    let mem_store = InMemoryBlobStore::new();
    env.import_sync_root_to_memory(&ws_id, &mem_store).await;
    let spy = Arc::new(E2eStorageSpy::new(mem_store));
    let state = env.build_desktop_state(cfg.path(), Arc::clone(&spy));
    let session_id = env
        .login_and_unlock(&state, email, password, &totp, device_id, passphrase)
        .await;

    EditorFixture {
        env,
        cfg,
        spy,
        state,
        ws_id,
        totp,
        device_id: device_id.to_owned(),
        passphrase: passphrase.to_owned(),
        session_id,
    }
}

fn find_folder_node<'a>(
    nodes: &'a [WorkspaceTreeNodeDto],
    target_path: &str,
) -> Option<&'a WorkspaceTreeNodeDto> {
    for node in nodes {
        if let WorkspaceTreeNodeDto::Folder { path, children, .. } = node {
            if path == target_path {
                return Some(node);
            }
            if let Some(found) = find_folder_node(children, target_path) {
                return Some(found);
            }
        }
    }
    None
}

fn find_file_node<'a>(
    nodes: &'a [WorkspaceTreeNodeDto],
    target_path: &str,
) -> Option<&'a WorkspaceTreeNodeDto> {
    for node in nodes {
        match node {
            WorkspaceTreeNodeDto::File { virtual_path, .. } if virtual_path == target_path => {
                return Some(node);
            }
            WorkspaceTreeNodeDto::Folder { children, .. } => {
                if let Some(found) = find_file_node(children, target_path) {
                    return Some(found);
                }
            }
            WorkspaceTreeNodeDto::File { .. } => {}
        }
    }
    None
}

fn make_test_payload_key() -> PayloadKey {
    let buf = generate_symmetric_key(MemoryLockPolicy::BestEffort).unwrap();
    PayloadKey::from_secret_buffer(buf).unwrap()
}

/// Unlocks and re-seals the encrypted workspace manifest directly via `veil-crypto` so
/// tests can exercise shared-blob manifest entries and inspect encrypted `custom_attributes`.
async fn mutate_raw_manifest<F>(fixture: &EditorFixture, mutate_fn: F)
where
    F: FnOnce(&mut WorkspaceManifest),
{
    let listing = fixture
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fixture.ws_id.clone(),
            passphrase: None,
            device_id: Some(fixture.device_id.clone()),
        })
        .await
        .unwrap();
    let storage_ws = StorageWsId::new(&fixture.ws_id).unwrap();
    let manifest_addr =
        BlobAddress::new(storage_ws, BlobId::new(&listing.manifest_blob_id).unwrap());
    let (raw_manifest, manifest_meta) = fixture
        .spy
        .get_blob(&manifest_addr)
        .await
        .unwrap()
        .into_bytes_bounded(10 * 1024 * 1024)
        .await
        .unwrap();

    let store = SessionStore::new(fixture.cfg.path().to_path_buf());
    let local_session = store.load_required().unwrap();
    let dev_id = veil_core::DeviceId::new(&fixture.device_id).unwrap();
    let keystore = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let op_registry = PurgeRegistry::new();
    let keypair = keystore
        .unlock_with_policy(
            &SecretText::new(fixture.passphrase.clone()),
            &op_registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
    let kp_handle = op_registry.register_secret(keypair);
    let api_client = VeilApiClient::new(&fixture.env.server_url)
        .unwrap()
        .with_clock(fixture.env.cli_clock())
        .with_dpop_signer(dev_id.clone(), kp_handle.clone());
    let resp = ephemeral_retrieve_verified(
        &api_client,
        &store,
        &local_session,
        None,
        &veil_core::WorkspaceId::new(&fixture.ws_id).unwrap(),
        &veil_core::ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &dev_id,
        Some(veil_cli::CapabilityAccessMode::Editable),
        fixture.env.clock.now(),
    )
    .await
    .unwrap();
    let env_wrap = veil_cli::envelope_codec::find_active_device_envelope(
        &resp.envelopes,
        &fixture.device_id,
        resp.current_key_version,
    )
    .unwrap();
    let (wkek_buf, cipher) = kp_handle
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                env_wrap,
                kp,
                &fixture.ws_id,
                &fixture.device_id,
                resp.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })
        .unwrap();
    let wkek = PayloadKey::from_secret_buffer(wkek_buf).unwrap();
    let crypto_ws_id = CryptoWsId::parse(&fixture.ws_id).unwrap();
    let enc = EncryptedWorkspaceManifest::from_bytes(&raw_manifest).unwrap();
    let mut manifest = enc
        .open(
            &crypto_ws_id,
            &wkek,
            veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap();
    mutate_fn(&mut manifest);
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
    fixture
        .spy
        .put_blob_atomic(
            &manifest_addr,
            BlobStream::from_bytes(resealed),
            WriteCondition::IfMatch(manifest_meta.version),
        )
        .await
        .unwrap();
}

async fn read_raw_manifest(fixture: &EditorFixture) -> WorkspaceManifest {
    let listing = fixture
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fixture.ws_id.clone(),
            passphrase: None,
            device_id: Some(fixture.device_id.clone()),
        })
        .await
        .unwrap();
    let storage_ws = StorageWsId::new(&fixture.ws_id).unwrap();
    let manifest_addr =
        BlobAddress::new(storage_ws, BlobId::new(&listing.manifest_blob_id).unwrap());
    let (raw_manifest, _) = fixture
        .spy
        .get_blob(&manifest_addr)
        .await
        .unwrap()
        .into_bytes_bounded(10 * 1024 * 1024)
        .await
        .unwrap();

    let store = SessionStore::new(fixture.cfg.path().to_path_buf());
    let local_session = store.load_required().unwrap();
    let dev_id = veil_core::DeviceId::new(&fixture.device_id).unwrap();
    let keystore = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
    let op_registry = PurgeRegistry::new();
    let keypair = keystore
        .unlock_with_policy(
            &SecretText::new(fixture.passphrase.clone()),
            &op_registry,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap();
    let kp_handle = op_registry.register_secret(keypair);
    let api_client = VeilApiClient::new(&fixture.env.server_url)
        .unwrap()
        .with_clock(fixture.env.cli_clock())
        .with_dpop_signer(dev_id.clone(), kp_handle.clone());
    let resp = ephemeral_retrieve_verified(
        &api_client,
        &store,
        &local_session,
        None,
        &veil_core::WorkspaceId::new(&fixture.ws_id).unwrap(),
        &veil_core::ResourceId::new(veil_core::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &dev_id,
        Some(veil_cli::CapabilityAccessMode::Editable),
        fixture.env.clock.now(),
    )
    .await
    .unwrap();
    let env_wrap = veil_cli::envelope_codec::find_active_device_envelope(
        &resp.envelopes,
        &fixture.device_id,
        resp.current_key_version,
    )
    .unwrap();
    let (wkek_buf, _cipher) = kp_handle
        .with_lock(|kp| {
            veil_cli::envelope_codec::unwrap_workspace_key_from_server(
                env_wrap,
                kp,
                &fixture.ws_id,
                &fixture.device_id,
                resp.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })
        .unwrap();
    let wkek = PayloadKey::from_secret_buffer(wkek_buf).unwrap();
    let crypto_ws_id = CryptoWsId::parse(&fixture.ws_id).unwrap();
    let enc = EncryptedWorkspaceManifest::from_bytes(&raw_manifest).unwrap();
    enc.open(
        &crypto_ws_id,
        &wkek,
        veil_cli::envelope_codec::WORKSPACE_MANIFEST_AAD_CONTEXT,
    )
    .unwrap()
}

// ============================================================================
// TIER 1 — FEATURE COVERAGE (HAPPY PATH)
// ============================================================================

fn build_manifest_wire_aad(schema_version: u16, ws_id: &CryptoWsId, context_aad: &[u8]) -> Vec<u8> {
    const DOMAIN: &[u8] = b"veil-encrypted-workspace-manifest-aad-v1";
    let ws_bytes = ws_id.as_str().as_bytes();
    let mut aad = Vec::with_capacity(DOMAIN.len() + 2 + 8 + ws_bytes.len() + 8 + context_aad.len());
    aad.extend_from_slice(DOMAIN);
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad.extend_from_slice(&(ws_bytes.len() as u64).to_be_bytes());
    aad.extend_from_slice(ws_bytes);
    aad.extend_from_slice(&(context_aad.len() as u64).to_be_bytes());
    aad.extend_from_slice(context_aad);
    aad
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap();
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn build_independent_legacy_manifest_wire(
    inner_version: u8,
    ws_id: &CryptoWsId,
    display_name: &str,
    revision: u64,
    ts: chrono::DateTime<Utc>,
    entry: (&str, &OpaqueBlobName),
    key_link: Option<&WrappedWorkspaceKeyLink>,
) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.push(inner_version);
    push_len_prefixed_str(&mut inner, ws_id.as_str());
    push_len_prefixed_str(&mut inner, display_name);
    inner.extend_from_slice(&revision.to_be_bytes());
    inner.extend_from_slice(&ts.timestamp().to_be_bytes());
    inner.extend_from_slice(&ts.timestamp_subsec_nanos().to_be_bytes());
    inner.extend_from_slice(&ts.timestamp().to_be_bytes());
    inner.extend_from_slice(&ts.timestamp_subsec_nanos().to_be_bytes());
    // 1 entry
    inner.extend_from_slice(&1u32.to_be_bytes());
    push_len_prefixed_str(&mut inner, entry.0);
    push_len_prefixed_str(&mut inner, entry.1.as_str());
    // 0 custom_attributes
    inner.extend_from_slice(&0u32.to_be_bytes());
    if inner_version == 2 {
        if let Some(link) = key_link {
            inner.extend_from_slice(&1u32.to_be_bytes());
            inner.extend_from_slice(&link.format_version.to_be_bytes());
            inner.extend_from_slice(&link.parent_wk_version.to_be_bytes());
            inner.extend_from_slice(&link.wrapped_wk_version.to_be_bytes());
            inner.push(link.wrap_cipher_suite.id());
            inner.extend_from_slice(&link.nonce);
            inner.extend_from_slice(&link.wrapped_wk_ciphertext);
        } else {
            inner.extend_from_slice(&0u32.to_be_bytes());
        }
    }
    let unpadded_len = 4 + inner.len();
    let padded_len = unpadded_len.div_ceil(256) * 256;
    let mut padded = vec![0u8; padded_len];
    let payload_len = u32::try_from(inner.len()).unwrap();
    padded[0..4].copy_from_slice(&payload_len.to_be_bytes());
    padded[4..4 + inner.len()].copy_from_slice(&inner);
    padded
}

fn assert_no_secret_leak(err: &DesktopError, secrets: &[&str]) {
    let msg = err.to_string();
    for secret in secrets {
        assert!(
            !msg.contains(secret),
            "error message leaked plaintext secret token `{secret}`: {msg}"
        );
    }
}

fn assert_manifest_put_precedes_all_deletes(
    op_log: &[(&'static str, String)],
    _previous_manifest_blob_id: &str,
) {
    let (manifest_put_idx, committed_manifest_blob_id) = op_log
        .iter()
        .enumerate()
        .find_map(|(idx, (op, blob_id))| (*op == "put").then_some((idx, blob_id.as_str())))
        .expect("expected fresh manifest put_blob_atomic event in storage op_log");
    let first_delete_idx = op_log
        .iter()
        .position(|(op, _)| *op == "delete")
        .expect("expected at least one delete_blob event in storage op_log");
    assert!(
        manifest_put_idx < first_delete_idx,
        "manifest commit put (idx {manifest_put_idx}) must strictly precede every delete_blob (first idx {first_delete_idx}); op_log={op_log:?}"
    );
    assert!(
        op_log
            .iter()
            .all(|(op, blob_id)| !(*op == "delete" && blob_id == committed_manifest_blob_id)),
        "newly committed manifest blob `{committed_manifest_blob_id}` must never appear in delete_blob calls"
    );
}

#[test]
fn t1_legacy_manifest_v1_v2_json_compat_and_v3_roundtrip() {
    let ws_id =
        CryptoWsId::parse("ws_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap();
    let blob_id = OpaqueBlobName::parse(
        "blob_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let now = Utc::now();
    let wkek = make_test_payload_key();
    let aad = build_manifest_wire_aad(WORKSPACE_MANIFEST_SCHEMA_VERSION, &ws_id, E2E_AAD_CONTEXT);

    // 1. Legacy JSON lacking `"folders"` key decodes cleanly with empty `BTreeSet`.
    let legacy_json = json!({
        "workspace_id": ws_id.as_str(),
        "display_name": "Legacy Secret Vault",
        "revision": 3,
        "created_at": now,
        "modified_at": now,
        "entries": {
            "/Legacy/Charter.md": blob_id.as_str()
        }
    });
    let mut legacy_manifest: WorkspaceManifest = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy_manifest.folders.is_empty());
    legacy_manifest.validate().unwrap();

    // Empty `folders` MUST be omitted when re-serialized to JSON (`skip_serializing_if`).
    let reserialized_empty: Value = serde_json::to_value(&legacy_manifest).unwrap();
    assert!(
        reserialized_empty.get("folders").is_none(),
        "empty folders set must be omitted in JSON for legacy compatibility"
    );

    // 2. V1 binary (empty `key_chain` & empty `folders`) MUST emit inner wire version byte `1`
    //    AND decode independently constructed V1 wire frames cleanly.
    let sealed_v1 = EncryptedWorkspaceManifest::seal(
        &ws_id,
        &legacy_manifest,
        CipherSuite::Aes256Gcm,
        &wkek,
        E2E_AAD_CONTEXT,
    )
    .unwrap();
    let decrypted_v1 = decrypt_bytes(&wkek, &aad, &sealed_v1.ciphertext).unwrap();
    assert_eq!(
        decrypted_v1.as_slice()[4],
        1,
        "manifest with empty key_chain and empty folders must emit V1 inner version byte (1)"
    );
    let bytes_v1 = sealed_v1.to_bytes().unwrap();
    let opened_v1 = EncryptedWorkspaceManifest::from_bytes(&bytes_v1)
        .unwrap()
        .open(&ws_id, &wkek, E2E_AAD_CONTEXT)
        .unwrap();
    assert_eq!(opened_v1, legacy_manifest);
    assert!(opened_v1.folders.is_empty());

    let raw_v1_padded = build_independent_legacy_manifest_wire(
        1,
        &ws_id,
        "Independent V1 Vault",
        7,
        now,
        ("/Legacy/V1Doc.md", &blob_id),
        None,
    );
    let independent_v1 = EncryptedWorkspaceManifest {
        schema_version: WORKSPACE_MANIFEST_SCHEMA_VERSION,
        ciphertext: encrypt_bytes(CipherSuite::Aes256Gcm, &wkek, &aad, &raw_v1_padded).unwrap(),
    };
    let decoded_independent_v1 = independent_v1.open(&ws_id, &wkek, E2E_AAD_CONTEXT).unwrap();
    assert_eq!(decoded_independent_v1.display_name, "Independent V1 Vault");
    assert_eq!(decoded_independent_v1.revision, 7);
    assert!(decoded_independent_v1.folders.is_empty());
    assert_eq!(decoded_independent_v1.key_chain.len(), 0);
    assert!(
        decoded_independent_v1
            .entries
            .contains_key("/Legacy/V1Doc.md")
    );

    // 3. V2 binary (non-empty `key_chain`, empty `folders`) MUST emit inner wire version byte `2`
    //    AND decode independently constructed V2 wire frames cleanly.
    let sample_link = WrappedWorkspaceKeyLink {
        format_version: 1,
        workspace_id: ws_id.as_str().to_owned(),
        parent_wk_version: 2,
        wrapped_wk_version: 1,
        wrap_cipher_suite: CipherSuite::Aes256Gcm,
        nonce: vec![0x11; 12],
        wrapped_wk_ciphertext: vec![0x22; 48],
    };
    let mut v2_manifest = legacy_manifest.clone();
    v2_manifest.key_chain.push(sample_link.clone());
    let sealed_v2 = EncryptedWorkspaceManifest::seal(
        &ws_id,
        &v2_manifest,
        CipherSuite::Aes256Gcm,
        &wkek,
        E2E_AAD_CONTEXT,
    )
    .unwrap();
    let decrypted_v2 = decrypt_bytes(&wkek, &aad, &sealed_v2.ciphertext).unwrap();
    assert_eq!(
        decrypted_v2.as_slice()[4],
        2,
        "manifest with non-empty key_chain and empty folders must emit V2 inner version byte (2)"
    );
    let bytes_v2 = sealed_v2.to_bytes().unwrap();
    let opened_v2 = EncryptedWorkspaceManifest::from_bytes(&bytes_v2)
        .unwrap()
        .open(&ws_id, &wkek, E2E_AAD_CONTEXT)
        .unwrap();
    assert_eq!(opened_v2.key_chain.len(), 1);
    assert!(opened_v2.folders.is_empty());

    let raw_v2_padded = build_independent_legacy_manifest_wire(
        2,
        &ws_id,
        "Independent V2 Vault",
        8,
        now,
        ("/Legacy/V2Doc.md", &blob_id),
        Some(&sample_link),
    );
    let independent_v2 = EncryptedWorkspaceManifest {
        schema_version: WORKSPACE_MANIFEST_SCHEMA_VERSION,
        ciphertext: encrypt_bytes(CipherSuite::Aes256Gcm, &wkek, &aad, &raw_v2_padded).unwrap(),
    };
    let decoded_independent_v2 = independent_v2.open(&ws_id, &wkek, E2E_AAD_CONTEXT).unwrap();
    assert_eq!(decoded_independent_v2.display_name, "Independent V2 Vault");
    assert_eq!(decoded_independent_v2.key_chain, vec![sample_link.clone()]);
    assert!(decoded_independent_v2.folders.is_empty());

    // 4. V3 binary (explicit `folders` populated) MUST emit inner wire version byte `3` and
    //    round-trip cleanly BOTH without key_chain AND with non-empty `key_chain` + `folders`!
    let added = legacy_manifest
        .add_folder("/ConfidentialProject/2026/Q4")
        .unwrap();
    assert_eq!(added.folder_path, "/ConfidentialProject/2026/Q4");
    assert_eq!(
        added.created_folders,
        vec![
            "/ConfidentialProject".to_owned(),
            "/ConfidentialProject/2026".to_owned(),
            "/ConfidentialProject/2026/Q4".to_owned(),
        ]
    );
    let json_with_folders: Value = serde_json::to_value(&legacy_manifest).unwrap();
    assert_eq!(
        json_with_folders["folders"],
        json!([
            "/ConfidentialProject",
            "/ConfidentialProject/2026",
            "/ConfidentialProject/2026/Q4"
        ])
    );

    let sealed_v3 = EncryptedWorkspaceManifest::seal(
        &ws_id,
        &legacy_manifest,
        CipherSuite::Aes256Gcm,
        &wkek,
        E2E_AAD_CONTEXT,
    )
    .unwrap();
    let decrypted_v3 = decrypt_bytes(&wkek, &aad, &sealed_v3.ciphertext).unwrap();
    assert_eq!(
        decrypted_v3.as_slice()[4],
        3,
        "manifest with non-empty folders must emit V3 inner version byte (3)"
    );
    let bytes_v3 = sealed_v3.to_bytes().unwrap();
    let mut opened_v3 = EncryptedWorkspaceManifest::from_bytes(&bytes_v3)
        .unwrap()
        .open(&ws_id, &wkek, E2E_AAD_CONTEXT)
        .unwrap();
    assert_eq!(opened_v3.folders, legacy_manifest.folders);
    assert_eq!(opened_v3.entries, legacy_manifest.entries);

    // 4b. V3 binary with BOTH non-empty `key_chain` AND non-empty `folders` simultaneously!
    let mut v3_combo = legacy_manifest.clone();
    v3_combo.key_chain.push(sample_link);
    let sealed_v3_combo = EncryptedWorkspaceManifest::seal(
        &ws_id,
        &v3_combo,
        CipherSuite::Aes256Gcm,
        &wkek,
        E2E_AAD_CONTEXT,
    )
    .unwrap();
    let decrypted_v3_combo = decrypt_bytes(&wkek, &aad, &sealed_v3_combo.ciphertext).unwrap();
    assert_eq!(
        decrypted_v3_combo.as_slice()[4],
        3,
        "manifest with both non-empty key_chain and non-empty folders must emit V3 (3)"
    );
    let opened_v3_combo =
        EncryptedWorkspaceManifest::from_bytes(&sealed_v3_combo.to_bytes().unwrap())
            .unwrap()
            .open(&ws_id, &wkek, E2E_AAD_CONTEXT)
            .unwrap();
    assert_eq!(opened_v3_combo.key_chain, v3_combo.key_chain);
    assert_eq!(opened_v3_combo.folders, v3_combo.folders);
    assert_eq!(opened_v3_combo.entries, v3_combo.entries);

    // 5. Redacted `Debug` MUST NEVER leak plaintext folder names, filenames, or display_name.
    let debug_str = format!("{opened_v3:?}");
    assert!(!debug_str.contains("ConfidentialProject"));
    assert!(!debug_str.contains("Charter.md"));
    assert!(!debug_str.contains("Legacy Secret Vault"));

    // 6. `purge()` / `Zeroize` + `is_purged()` scrub explicit folders & entries cleanly.
    assert!(!opened_v3.is_purged());
    opened_v3.purge();
    assert!(opened_v3.is_purged());
    assert!(opened_v3.folders.is_empty());
    assert!(opened_v3.entries.is_empty());
    assert_eq!(opened_v3.display_name, "");
}

#[tokio::test]
async fn t1_create_single_and_multi_segment_nested_folders_without_readme() {
    let fx = setup_editor_fixture("/Legacy/Intro.md", b"# Legacy Intro\n").await;
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());

    // Legacy workspace starts with empty explicit folders list.
    let initial = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(initial.folders, Vec::<String>::new());

    // 1. Single-segment folder under root.
    let reports = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Reports".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(reports.folder_path, "/Reports");
    assert_eq!(reports.created_folders, vec!["/Reports".to_owned()]);
    assert!(reports.manifest_revision > initial.manifest_revision);

    // 2. Multi-segment nested path under root (`Finance/2026/Q4`).
    let q4 = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Finance/2026/Q4".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(q4.folder_path, "/Finance/2026/Q4");
    assert_eq!(
        q4.created_folders,
        vec![
            "/Finance".to_owned(),
            "/Finance/2026".to_owned(),
            "/Finance/2026/Q4".to_owned(),
        ]
    );

    // 3. Nested relative subfolder under existing `/Finance`.
    let budget = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/Finance".to_owned(),
            folder_name: "2026/Board/Drafts".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(budget.folder_path, "/Finance/2026/Board/Drafts");
    assert_eq!(
        budget.created_folders,
        vec![
            "/Finance/2026/Board".to_owned(),
            "/Finance/2026/Board/Drafts".to_owned(),
        ]
    );

    // 4. Assert ZERO `Readme.md` entries exist in manifest listing or tree!
    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert!(
        !listing
            .entries
            .iter()
            .any(|e| e.virtual_path.to_ascii_lowercase().contains("readme")),
        "nested folder creation MUST NOT create any dummy Readme.md files"
    );
    for expected in [
        "/Reports",
        "/Finance",
        "/Finance/2026",
        "/Finance/2026/Q4",
        "/Finance/2026/Board",
        "/Finance/2026/Board/Drafts",
    ] {
        assert!(
            listing.folders.contains(&expected.to_owned()),
            "expected explicit folder {expected} in listing"
        );
    }

    // 5. Materialize tree via `browse_workspace_tree` and verify empty nested folders have
    //    `file_count == 0` and clean hierarchy.
    let (sink, _rx) = ChannelSyncEventSink::channel();
    let tree = sync_mgr
        .browse_workspace_tree(
            &fx.state,
            BrowseWorkspaceRequest {
                workspace_id: fx.ws_id.clone(),
                passphrase: None,
                device_id: Some(fx.device_id.clone()),
            },
            sink,
        )
        .await
        .unwrap();
    assert_eq!(tree.total_files, 1);
    assert_eq!(tree.total_folders, 7); // Legacy + 6 explicit folders
    assert!(find_file_node(&tree.nodes, "/Reports/Readme.md").is_none());
    assert!(find_file_node(&tree.nodes, "/Finance/2026/Q4/Readme.md").is_none());
    match find_folder_node(&tree.nodes, "/Finance/2026/Q4") {
        Some(WorkspaceTreeNodeDto::Folder {
            file_count,
            children,
            ..
        }) => {
            assert_eq!(*file_count, 0);
            assert_eq!(children.len(), 0);
        }
        other => panic!("expected empty folder node /Finance/2026/Q4, got {other:?}"),
    }
    match find_folder_node(&tree.nodes, "/Finance/2026/Board/Drafts") {
        Some(WorkspaceTreeNodeDto::Folder {
            file_count,
            children,
            ..
        }) => {
            assert_eq!(*file_count, 0);
            assert_eq!(children.len(), 0);
        }
        other => panic!("expected empty folder node /Finance/2026/Board/Drafts, got {other:?}"),
    }
}

#[tokio::test]
async fn t1_file_and_folder_subtree_rename_and_resource_attr_continuity() {
    let fx = setup_editor_fixture("/Seed.md", b"# Seed\n").await;

    for folder in ["Alpha/Sub", "Alpha/EmptyChild", "Alpha2"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }

    let doc_a = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Alpha/Sub/Report.md".to_owned(),
            initial_content: SecretText::new("# Alpha Sub Report\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let doc_sibling = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Alpha2/Sibling.md".to_owned(),
            initial_content: SecretText::new("# Sibling\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Open `/Alpha/Sub/Report.md` so we can verify ActiveDocumentSession sync on rename.
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&fx.state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&fx.state);
    let opened = editor_io
        .open_editable_document(
            &fx.state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: fx.ws_id.clone(),
                resource_id: doc_a.resource_id.clone(),
                device_id: Some(fx.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(fx.session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_session_id = opened.document.document_session_id;

    // 1. Rename file `/Alpha/Sub/Report.md` -> `/Alpha/Sub/ExecutiveSummary.md`.
    let renamed_file = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Alpha/Sub/Report.md".to_owned(),
            new_name: "ExecutiveSummary.md".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(renamed_file.old_path, "/Alpha/Sub/Report.md");
    assert_eq!(renamed_file.new_path, "/Alpha/Sub/ExecutiveSummary.md");
    assert_eq!(renamed_file.updated_file_count, 1);
    assert_eq!(renamed_file.updated_folder_count, 0);

    // 2. Rename ancestor folder `/Alpha` -> `/Beta` (subtree includes file + empty subfolder).
    let renamed_folder = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha".to_owned(),
            new_name: "Beta".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(renamed_folder.old_path, "/Alpha");
    assert_eq!(renamed_folder.new_path, "/Beta");
    assert_eq!(renamed_folder.updated_file_count, 1);
    assert_eq!(renamed_folder.updated_folder_count, 3); // /Beta, /Beta/Sub, /Beta/EmptyChild

    // Verify listing preserves `resource_id`, rewrote empty subfolder, and left `/Alpha2` untouched.
    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    let moved_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Beta/Sub/ExecutiveSummary.md")
        .expect("renamed file must exist at /Beta/Sub/ExecutiveSummary.md");
    assert_eq!(
        moved_entry.resource_id.as_deref(),
        Some(doc_a.resource_id.as_str())
    );
    let sibling_entry = listing
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Alpha2/Sibling.md")
        .expect("sibling /Alpha2/Sibling.md must be untouched");
    assert_eq!(
        sibling_entry.resource_id.as_deref(),
        Some(doc_sibling.resource_id.as_str())
    );
    assert!(listing.folders.contains(&"/Beta/EmptyChild".to_owned()));
    assert!(listing.folders.contains(&"/Alpha2".to_owned()));
    assert!(!listing.folders.contains(&"/Alpha".to_owned()));

    // Verify `ActiveDocumentSession` synced to the new path and filename!
    let sess = fx.state.session_state();
    let active = sess
        .open_document_sessions
        .iter()
        .find(|d| d.document_session_id == doc_session_id)
        .unwrap();
    assert_eq!(active.virtual_path, "/Beta/Sub/ExecutiveSummary.md");
    assert_eq!(active.original_filename, "ExecutiveSummary.md");
}

#[tokio::test]
async fn t1_file_and_folder_subtree_move_and_parent_preservation() {
    let fx = setup_editor_fixture("/ImplicitOnly/LegacyNote.md", b"# Legacy\n").await;

    for folder in ["Team/Sub", "Team/EmptyLeaf", "Archive"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }
    let team_doc = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Team/Sub/Roadmap.md".to_owned(),
            initial_content: SecretText::new("# Roadmap\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 1. Move sole file out of implicit non-root folder `/ImplicitOnly/LegacyNote.md` -> `/`.
    //    `/ImplicitOnly` MUST be preserved in `manifest.folders` so it doesn't vanish!
    let moved_file = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/ImplicitOnly/LegacyNote.md".to_owned(),
            destination_folder_path: "/".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved_file.destination_path, "/LegacyNote.md");
    assert_eq!(moved_file.moved_file_count, 1);
    assert_eq!(moved_file.moved_folder_count, 0);

    // 2. Move nested folder subtree `/Team` into `/Archive` -> `/Archive/Team`.
    let moved_into_archive = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Team".to_owned(),
            destination_folder_path: "/Archive".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved_into_archive.destination_path, "/Archive/Team");
    assert_eq!(moved_into_archive.moved_file_count, 1);
    assert_eq!(moved_into_archive.moved_folder_count, 3);

    let after_archive = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(
        after_archive.folders.contains(&"/ImplicitOnly".to_owned()),
        "non-root parent /ImplicitOnly must be preserved when its sole file moves out"
    );
    assert!(
        after_archive
            .folders
            .contains(&"/Archive/Team/EmptyLeaf".to_owned())
    );
    let roadmap_entry = after_archive
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Archive/Team/Sub/Roadmap.md")
        .unwrap();
    assert_eq!(
        roadmap_entry.resource_id.as_deref(),
        Some(team_doc.resource_id.as_str())
    );

    // 3. Move `/Archive/Team` back to root `"/"` -> `/Team` (preserving `/Archive`).
    let moved_back = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Archive/Team".to_owned(),
            destination_folder_path: "/".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved_back.destination_path, "/Team");

    let after_root = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(after_root.folders.contains(&"/Archive".to_owned()));
    assert!(after_root.folders.contains(&"/Team/EmptyLeaf".to_owned()));
    let restored_roadmap = after_root
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Team/Sub/Roadmap.md")
        .unwrap();
    assert_eq!(
        restored_roadmap.resource_id.as_deref(),
        Some(team_doc.resource_id.as_str())
    );
}

#[tokio::test]
async fn t1_file_delete_preserves_parent_and_cleans_orphan_blob() {
    let fx = setup_editor_fixture("/Projects/Solo.md", b"# Solo Project File\n").await;
    let initial = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    let solo_blob_id = initial.entries[0].opaque_blob_id.clone();
    let manifest_blob_id = initial.manifest_blob_id.clone();

    fx.spy.reset_metrics();
    let deleted = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/Projects/Solo.md".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(deleted.deleted_path, "/Projects/Solo.md");
    assert_eq!(deleted.deleted_file_count, 1);
    assert_eq!(deleted.deleted_folder_count, 0);
    assert_eq!(deleted.deleted_blob_count, 1);
    assert_eq!(deleted.deleted_paths, vec!["/Projects/Solo.md".to_owned()]);

    // Post-commit orphan blob deleted from blind storage; newly committed manifest blob intact.
    assert!(fx.spy.deleted_blobs().contains(&solo_blob_id));
    assert_eq!(fx.spy.deleted_blobs().len(), 2);
    let live_manifest_blob_id = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap()
        .manifest_blob_id;
    assert_ne!(live_manifest_blob_id, manifest_blob_id);
    let storage_ws = StorageWsId::new(&fx.ws_id).unwrap();
    let storage_blobs: Vec<String> = fx
        .spy
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert!(storage_blobs.contains(&live_manifest_blob_id));
    assert!(!storage_blobs.contains(&solo_blob_id));

    // Parent folder `/Projects` is preserved in `manifest.folders` and tree!
    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(listing.entries.len(), 0);
    assert!(listing.folders.contains(&"/Projects".to_owned()));

    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let (sink, _rx) = ChannelSyncEventSink::channel();
    let tree = sync_mgr
        .browse_workspace_tree(
            &fx.state,
            BrowseWorkspaceRequest {
                workspace_id: fx.ws_id.clone(),
                passphrase: None,
                device_id: Some(fx.device_id.clone()),
            },
            sink,
        )
        .await
        .unwrap();
    assert!(find_folder_node(&tree.nodes, "/Projects").is_some());
}

#[tokio::test]
async fn t1_empty_and_recursive_folder_delete_and_blob_cleanup() {
    let fx = setup_editor_fixture("/Keep.md", b"# Keep\n").await;

    for folder in ["EmptyBox", "Bundle/Nested", "Bundle/EmptySub"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }
    let file1 = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Bundle/Nested/One.md".to_owned(),
            initial_content: SecretText::new("# One\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let file2 = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Bundle/Nested/Two.md".to_owned(),
            initial_content: SecretText::new("# Two\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 1. Delete empty folder with `recursive: false`.
    let del_empty = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/EmptyBox".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_empty.deleted_folder_count, 1);
    assert_eq!(del_empty.deleted_file_count, 0);
    assert_eq!(del_empty.deleted_blob_count, 0);

    // Seed a `shares:<resource_id>` attribute alongside `res:/Bundle/Nested/One.md` to verify
    // recursive delete cleans up both `res:` and unreferenced `shares:` custom attributes!
    let manifest_before_del = read_raw_manifest(&fx).await;
    let one_res_key = veil_cli::envelope_codec::manifest_resource_attr_key("/Bundle/Nested/One.md");
    let one_res_id = manifest_before_del
        .custom_attributes
        .get(&one_res_key)
        .cloned()
        .unwrap_or_else(|| file1.resource_id.clone());
    let one_shares_key = format!("shares:{one_res_id}");
    let seed_res_key = one_res_key.clone();
    let seed_res_id = one_res_id.clone();
    let seed_shares_key = one_shares_key.clone();
    mutate_raw_manifest(&fx, move |manifest| {
        manifest
            .custom_attributes
            .entry(seed_res_key)
            .or_insert(seed_res_id);
        manifest
            .custom_attributes
            .insert(seed_shares_key, "viewer@example.test".to_owned());
    })
    .await;
    let manifest_blob_id = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap()
        .manifest_blob_id;

    // 2. Delete nested non-empty folder with `recursive: true`.
    fx.spy.reset_metrics();
    let del_rec = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Bundle".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_rec.deleted_file_count, 2);
    assert_eq!(del_rec.deleted_folder_count, 3);
    assert_eq!(del_rec.deleted_blob_count, 2);
    let deleted_blobs = fx.spy.deleted_blobs();
    assert!(deleted_blobs.contains(&file1.opaque_blob_id));
    assert!(deleted_blobs.contains(&file2.opaque_blob_id));
    assert_manifest_put_precedes_all_deletes(&fx.spy.op_log(), &manifest_blob_id);

    // Verify `custom_attributes` (`res:` AND `shares:`) for deleted files were cleaned up!
    let manifest = read_raw_manifest(&fx).await;
    assert!(!manifest.custom_attributes.contains_key(&one_res_key));
    assert!(!manifest.custom_attributes.contains_key(&one_shares_key));
    assert!(!manifest.custom_attributes.contains_key(
        &veil_cli::envelope_codec::manifest_resource_attr_key("/Bundle/Nested/Two.md")
    ));
    assert!(manifest.entries.contains_key("/Keep.md"));
    assert!(manifest.folders.is_empty());
}

// ============================================================================
// TIER 2 — BOUNDARY & CORNER CASES
// ============================================================================

#[tokio::test]
async fn t2_depth_and_segment_length_boundaries() {
    // 1. Direct `veil-crypto` segment-byte boundary: 200 UTF-8 bytes accepted vs 201 rejected
    //    (both ASCII and multibyte UTF-8).
    let ascii_200 = "a".repeat(MAX_FOLDER_SEGMENT_BYTES);
    let ascii_201 = "a".repeat(MAX_FOLDER_SEGMENT_BYTES + 1);
    assert!(validate_folder_segment(&ascii_200).is_ok());
    assert!(validate_folder_segment(&ascii_201).is_err());

    // 50 x 4-byte emoji = 200 UTF-8 bytes; 50 x 4-byte + 'x' = 201 bytes.
    let utf8_200 = "\u{1F4C1}".repeat(50);
    assert_eq!(utf8_200.len(), 200);
    let utf8_201 = format!("{utf8_200}x");
    assert_eq!(utf8_201.len(), 201);
    assert!(validate_folder_segment(&utf8_200).is_ok());
    assert!(validate_folder_segment(&utf8_201).is_err());

    // 2. End-to-end IPC depth 64 accepted vs depth 65 rejected; subtree move depth overflow
    //    fails atomically with ZERO mutation.
    let fx = setup_editor_fixture("/Root.md", b"# Root\n").await;

    // 200-byte multibyte folder accepted via IPC; 201-byte rejected with zero storage writes.
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: utf8_200,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    fx.spy.reset_metrics();
    let seg_201_err = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: utf8_201,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(seg_201_err, DesktopError::InvalidInput(_)));
    assert_eq!(fx.spy.put_count(), 0);

    // Depth 64 folder accepted.
    let depth_64 = (1..=MAX_FOLDER_PATH_SEGMENTS)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let created_64 = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: depth_64.clone(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(created_64.folder_path, format!("/{depth_64}"));

    // Depth 65 folder rejected.
    fx.spy.reset_metrics();
    let err_65 = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: format!("/{depth_64}"),
            folder_name: "overflow".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_65, DesktopError::InvalidInput(_)));
    assert_eq!(fx.spy.put_count(), 0);

    // Subtree move that would push leaf beyond depth 64 MUST fail atomically with zero mutation.
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "TwoDeep/Child".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    let depth_63_path = format!(
        "/{}",
        (1..=63)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/")
    );
    fx.spy.reset_metrics();
    let move_overflow = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/TwoDeep".to_owned(),
            destination_folder_path: depth_63_path,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(move_overflow, DesktopError::InvalidInput(_)));
    assert_eq!(fx.spy.put_count(), 0);

    // Verify `/TwoDeep/Child` still sits untouched at its original location.
    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(listing.folders.contains(&"/TwoDeep/Child".to_owned()));
}

#[tokio::test]
async fn t2_windows_reserved_bidi_control_and_traversal_rejection() {
    // 1. Direct `veil-crypto` validation across full Windows reserved device name matrix,
    //    Bidi/format chars, control chars, and malformed path structures.
    let reserved_names = [
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "con",
        "Nul.txt",
        "COM1.tar.gz",
        "lpt9 .docx",
        "PRN.",
    ];
    for name in reserved_names {
        assert!(
            validate_folder_segment(name).is_err(),
            "expected Windows reserved name `{name}` to be rejected"
        );
        assert!(
            validate_folder_path(&format!("/{name}")).is_err(),
            "expected path `/{name}` to be rejected"
        );
    }

    let bidi_chars = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}',
    ];
    for ch in bidi_chars {
        let seg = format!("Doc{ch}Name");
        assert!(
            validate_folder_segment(&seg).is_err(),
            "expected Bidi/format char U+{:04X} to be rejected",
            ch as u32
        );
    }

    for bad_path in [
        "/",
        "NoLeadingSlash",
        "/Trailing/",
        "/Double//Slash",
        "/A/./B",
        "/A/../B",
        "/Back\\Slash",
        "/Null\0Byte",
        "/New\nLine",
        "/Tab\tChar",
        "/Del\x7fChar",
    ] {
        assert!(
            validate_folder_path(bad_path).is_err(),
            "expected malformed folder path `{bad_path:?}` to be rejected"
        );
    }

    // 2. End-to-end IPC rejections on create, rename, move, and delete (including root `"/"`).
    let fx = setup_editor_fixture("/Safe/File.md", b"# Safe\n").await;
    fx.spy.reset_metrics();

    for (bad, leak_tokens) in [
        ("..", &[][..]),
        (".", &[][..]),
        ("SecretA\\SecretB", &["SecretA", "SecretB"][..]),
        ("CON", &[][..]),
        ("NUL.txt", &["NUL.txt"][..]),
        ("LPT9 .pdf", &["LPT9"][..]),
        ("Bad\u{202E}SecretDir", &["SecretDir"][..]),
        ("Bad\u{061C}SecretDir", &["SecretDir"][..]),
        ("Bad\u{FEFF}SecretDir", &["SecretDir"][..]),
        ("Ctrl\nSecretName", &["SecretName"][..]),
        ("%2e%2e", &[][..]),
        ("%2f", &[][..]),
        ("TrailingDot.", &["TrailingDot"][..]),
        ("res_workspace_manifest", &["res_workspace_manifest"][..]),
        ("Reports/", &["Reports"][..]),
        ("/Reports", &["Reports"][..]),
        ("Finance//Q4", &["Finance", "Q4"][..]),
    ] {
        let err = create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: bad.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for create folder `{bad:?}`, got {err:?}"
        );
        assert_no_secret_leak(&err, leak_tokens);
    }

    // Reject malformed `parent_folder_path` with double `//`, missing leading `/`, or traversal
    // and ZERO plaintext path/name leakage.
    for bad_parent in ["/Safe//Nested", "/Safe//", "Safe", "/Safe/../Other"] {
        let err = create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: bad_parent.to_owned(),
                folder_name: "SecretChildName".to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for bad parent `{bad_parent}`, got {err:?}"
        );
        assert_no_secret_leak(&err, &["Safe", "Nested", "Other", "SecretChildName"]);
    }

    // Reject trailing `/` and double `//` on existing item paths (`rename` / `delete`) with zero leak.
    for bad_item_path in ["/Safe/", "/Safe//File.md"] {
        let err = delete_workspace_item_inner(
            &fx.state,
            DeleteWorkspaceItemRequest {
                workspace_id: fx.ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                target_path: bad_item_path.to_owned(),
                recursive: false,
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for bad item path `{bad_item_path}`, got {err:?}"
        );
        assert_no_secret_leak(&err, &["Safe", "File.md"]);
    }

    // Reject path separator, Windows reserved names, Bidi chars, and traversal in
    // `rename_workspace_item.new_name` with ZERO plaintext path/name leakage.
    for (bad_new_name, leak_tokens) in [
        (
            "Sub/SecretFile.md",
            &["Sub", "SecretFile", "Safe", "File.md"][..],
        ),
        ("CON", &["Safe", "File.md"][..]),
        ("NUL.txt", &["NUL.txt", "Safe", "File.md"][..]),
        ("Bad\u{202E}Dir", &["Bad", "Safe", "File.md"][..]),
        ("..", &["Safe", "File.md"][..]),
    ] {
        let rename_err = rename_workspace_item_inner(
            &fx.state,
            RenameWorkspaceItemRequest {
                workspace_id: fx.ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/Safe/File.md".to_owned(),
                new_name: bad_new_name.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(rename_err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for rename new_name `{bad_new_name:?}`, got {rename_err:?}"
        );
        assert_no_secret_leak(&rename_err, leak_tokens);
    }

    // Reject root `"/"` rename, move, and delete with zero leak.
    let root_rename = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/".to_owned(),
            new_name: "RootRenamed".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(root_rename, DesktopError::InvalidInput(_)));
    assert_no_secret_leak(&root_rename, &["RootRenamed"]);

    let root_move = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/".to_owned(),
            destination_folder_path: "/Safe".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(root_move, DesktopError::InvalidInput(_)));
    assert_no_secret_leak(&root_move, &["Safe"]);

    let root_delete = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(root_delete, DesktopError::InvalidInput(_)));
    assert_eq!(fx.spy.put_count(), 0);
}

#[tokio::test]
async fn t2_file_folder_and_case_collisions_plus_case_only_self_rename() {
    let fx = setup_editor_fixture("/Ledger", b"# File without extension\n").await;

    for folder in ["reports", "Alpha", "Alpha2"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }
    wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Alpha/A.md".to_owned(),
            initial_content: SecretText::new("# A\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Alpha2/B.md".to_owned(),
            initial_content: SecretText::new("# B\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // 1. Exact file/folder collision: creating folder `/Ledger` when file `/Ledger` exists.
    let exact_col = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Ledger".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(exact_col, DesktopError::Conflict(_)));

    // 2. File-as-ancestor collision: creating folder `/Ledger/2026` when file `/Ledger` exists.
    let ancestor_col = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Ledger/2026".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(ancestor_col, DesktopError::Conflict(_)));

    // 3. Case-only self-rename (`reports` -> `Reports`) MUST SUCCEED!
    let case_self = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/reports".to_owned(),
            new_name: "Reports".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(case_self.old_path, "/reports");
    assert_eq!(case_self.new_path, "/Reports");

    // 4. Case-insensitive sibling collision (`/Alpha2` -> `REPORTS`) MUST FAIL with Conflict!
    let sibling_col = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha2".to_owned(),
            new_name: "REPORTS".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(sibling_col, DesktopError::Conflict(_)));

    // 4b. Renaming a file to collide with an existing folder (`/Ledger` -> `Reports`) MUST FAIL!
    let file_onto_folder_col = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Ledger".to_owned(),
            new_name: "Reports".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(file_onto_folder_col, DesktopError::Conflict(_)));
    assert_no_secret_leak(&file_onto_folder_col, &["Ledger", "Reports"]);

    // 5. Prefix-boundary isolation: renaming `/Alpha` -> `/Gamma` MUST NOT touch `/Alpha2/B.md`.
    rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Alpha".to_owned(),
            new_name: "Gamma".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(listing.entries.iter().any(|e| e.virtual_path == "/Ledger"));
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Gamma/A.md")
    );
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Alpha2/B.md")
    );
    assert!(listing.folders.contains(&"/Reports".to_owned()));
    assert!(!listing.folders.contains(&"/reports".to_owned()));
}

#[tokio::test]
async fn t2_move_cycle_noop_and_missing_destination_rejection() {
    let fx = setup_editor_fixture("/Parent/Child/Leaf.md", b"# Leaf\n").await;
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Parent/Child/GrandChild".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    fx.spy.reset_metrics();
    let invalid_folder_moves = [
        // Self-move
        ("/Parent/Child", "/Parent/Child"),
        // Move into descendant
        ("/Parent/Child", "/Parent/Child/GrandChild"),
        // Current-parent no-op
        ("/Parent/Child", "/Parent"),
        // Nonexistent destination
        ("/Parent/Child", "/MissingDestination"),
    ];
    for (src, dst) in invalid_folder_moves {
        let err = move_workspace_item_inner(
            &fx.state,
            MoveWorkspaceItemRequest {
                workspace_id: fx.ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                source_path: src.to_owned(),
                destination_folder_path: dst.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for folder move {src} -> {dst}, got {err:?}"
        );
    }

    // Current-parent no-op for a file AND nonexistent destination for a file.
    for dst in ["/Parent/Child", "/GhostFolder"] {
        let err = move_workspace_item_inner(
            &fx.state,
            MoveWorkspaceItemRequest {
                workspace_id: fx.ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/Parent/Child/Leaf.md".to_owned(),
                destination_folder_path: dst.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput for file move to {dst}, got {err:?}"
        );
    }

    assert_eq!(
        fx.spy.put_count(),
        0,
        "rejected moves must perform ZERO storage mutations"
    );
}

#[tokio::test]
async fn t2_nonempty_folder_delete_structured_counts_and_shared_blob_and_delete_failure_tolerance()
{
    let fx = setup_editor_fixture("/Keep.md", b"# Keep\n").await;
    let initial = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    let manifest_blob_id = initial.manifest_blob_id.clone();

    // Build `/VaultDir` containing 2 subfolders (`/VaultDir/Sub`, `/VaultDir/Empty`) and 3 files.
    for folder in ["VaultDir/Sub", "VaultDir/Empty"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: folder.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }
    for path in [
        "/VaultDir/One.md",
        "/VaultDir/Sub/Two.md",
        "/VaultDir/Sub/Three.md",
    ] {
        wiki_create_page_inner(
            &fx.state,
            CreateWikiPageRequest {
                workspace_id: fx.ws_id.clone(),
                virtual_path: path.to_owned(),
                initial_content: SecretText::new("# Content\n".to_owned()),
                passphrase: None,
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap();
    }

    // (a) Non-empty folder delete with `recursive: false` returns structured `folder_not_empty`
    //     counts (`child_file_count = 3`, `child_folder_count = 2`, `child_count = 5`) and ZERO
    //     manifest or blob mutations.
    fx.spy.reset_metrics();
    let err = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/VaultDir".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(fx.spy.put_count(), 0);
    assert_eq!(fx.spy.delete_count(), 0);
    assert!(matches!(
        err,
        DesktopError::FolderNotEmpty {
            child_file_count: 3,
            child_folder_count: 2,
            restricted_file_count: 0,
        }
    ));
    let dto = err.to_ipc_dto();
    assert_eq!(dto.code, "folder_not_empty");
    assert_eq!(dto.child_file_count, Some(3));
    assert_eq!(dto.child_folder_count, Some(2));
    assert_eq!(dto.child_count, Some(5));
    assert_eq!(dto.restricted_file_count, Some(0));
    assert!(!dto.message.contains("VaultDir"));

    // (b) Shared blob preservation: create `/SharedA.md` and point `/SharedB.md` at the SAME
    //     `OpaqueBlobName`. Deleting `/SharedA.md` MUST preserve the shared blob; deleting
    //     `/SharedB.md` afterwards MUST clean up the blob.
    let shared_doc = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/SharedA.md".to_owned(),
            initial_content: SecretText::new("# Shared Blob\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let shared_blob = OpaqueBlobName::parse(&shared_doc.opaque_blob_id).unwrap();
    mutate_raw_manifest(&fx, move |manifest| {
        manifest.record_entry("/SharedB.md", shared_blob).unwrap();
    })
    .await;

    fx.spy.reset_metrics();
    let del_a = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/SharedA.md".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_a.deleted_file_count, 1);
    assert_eq!(del_a.deleted_blob_count, 0);
    assert!(!fx.spy.deleted_blobs().contains(&shared_doc.opaque_blob_id));
    assert_eq!(fx.spy.delete_count(), 1);

    fx.spy.reset_metrics();
    let del_b = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/SharedB.md".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(del_b.deleted_file_count, 1);
    assert_eq!(del_b.deleted_blob_count, 1);
    assert!(fx.spy.deleted_blobs().contains(&shared_doc.opaque_blob_id));
    assert_eq!(fx.spy.deleted_blobs().len(), 2);
    assert_manifest_put_precedes_all_deletes(&fx.spy.op_log(), &manifest_blob_id);

    // (c) Post-commit `StorageBackend::delete_blob` failure tolerance: inject failure on
    //     `delete_blob`; `delete_workspace_item` MUST STILL return `Ok`, manifest commit MUST
    //     strictly precede every `delete_blob` call, manifest MUST reflect deletion, and
    //     (d) manifest blob MUST NEVER be deleted.
    fx.spy.reset_metrics();
    fx.spy.set_fail_delete_blob(true);
    let del_tolerant = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/VaultDir".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    fx.spy.set_fail_delete_blob(false);

    assert_eq!(del_tolerant.deleted_file_count, 3);
    assert_eq!(del_tolerant.deleted_folder_count, 3);
    assert_eq!(
        del_tolerant.deleted_blob_count, 0,
        "failed post-commit delete_blob calls must not count as deleted blobs"
    );
    assert_eq!(
        fx.spy.delete_count(),
        4,
        "post-commit cleanup must attempt deleting 1 superseded manifest blob + all 3 orphaned blobs"
    );
    assert_manifest_put_precedes_all_deletes(&fx.spy.op_log(), &manifest_blob_id);

    let after = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(!after.folders.iter().any(|f| f.starts_with("/VaultDir")));
    assert!(
        !after
            .entries
            .iter()
            .any(|e| e.virtual_path.starts_with("/VaultDir"))
    );

    // (e) When manifest `put_blob_atomic` FAILS during `delete_workspace_item_inner`, ZERO
    //     `delete_blob` calls may execute and the target file + its blob must remain intact!
    let fail_put_doc = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/FailPutTarget.md".to_owned(),
            initial_content: SecretText::new("# Must Survive Put Failure\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    fx.spy.reset_metrics();
    fx.spy.set_fail_put_blob(true);
    let put_fail_err = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/FailPutTarget.md".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    fx.spy.set_fail_put_blob(false);
    assert!(
        matches!(put_fail_err, DesktopError::Storage(_)),
        "expected Storage error when put_blob_atomic fails, got {put_fail_err:?}"
    );
    assert_eq!(
        fx.spy.delete_count(),
        0,
        "ZERO delete_blob calls may happen when manifest put_blob_atomic fails"
    );

    let storage_ws = StorageWsId::new(&fx.ws_id).unwrap();
    let blobs_on_disk: Vec<String> = fx
        .spy
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert!(blobs_on_disk.contains(&fail_put_doc.opaque_blob_id));
    let still_present = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(blobs_on_disk.contains(&still_present.manifest_blob_id));
    assert!(
        still_present
            .entries
            .iter()
            .any(|e| e.virtual_path == "/FailPutTarget.md")
    );
}

#[tokio::test]
async fn t2_security_gates_viewonly_locked_inline_passphrase_totp_continuity_and_zero_path_leak() {
    let env = E2eServerEnv::spawn().await;
    let mut admin = env.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let (owner_uid, owner_totp) = env
        .provision_user(
            owner_cfg.path(),
            "owner@sec.veil.test",
            "OwnerSecPassword!2026",
            "dev_sec_owner",
            "OwnerSecVault!2026",
        )
        .await;
    let viewer_cfg = tempfile::tempdir().unwrap();
    let (viewer_uid, viewer_totp) = env
        .provision_user(
            viewer_cfg.path(),
            "viewer@sec.veil.test",
            "ViewerSecPassword!2026",
            "dev_sec_viewer",
            "ViewerSecVault!2026",
        )
        .await;

    let ws_id = env
        .create_workspace(
            owner_cfg.path(),
            &owner_totp,
            "OwnerSecVault!2026",
            "Security Gate Vault",
        )
        .await;
    env.assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;
    env.assign_role(&mut admin, &ws_id, &viewer_uid, "viewer")
        .await;
    env.seed_file_via_cli(
        owner_cfg.path(),
        &owner_totp,
        "OwnerSecVault!2026",
        &ws_id,
        "/TopSecretAlpha/Classified.md",
        b"# Classified\n",
    )
    .await;
    env.grant_workspace_manifest_access(
        owner_cfg.path(),
        &owner_totp,
        "OwnerSecVault!2026",
        &ws_id,
        &viewer_uid,
    )
    .await;

    let mem_store = InMemoryBlobStore::new();
    env.import_sync_root_to_memory(&ws_id, &mem_store).await;
    let spy = Arc::new(E2eStorageSpy::new(mem_store));

    // (1) Inline `passphrase` field MUST be rejected at serde deserialization (`deny_unknown_fields`)
    //     for ALL 4 commands!
    assert!(
        serde_json::from_str::<CreateWorkspaceFolderRequest>(
            r#"{"workspace_id":"ws_1","folder_name":"Secret","passphrase":"inline"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RenameWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","current_path":"/A","new_name":"B","passphrase":"inline"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<MoveWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","source_path":"/A","destination_folder_path":"/","passphrase":"inline"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<DeleteWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","target_path":"/A","passphrase":"inline"}"#
        )
        .is_err()
    );

    // Request `Debug` implementations MUST redact secret paths & names!
    let secret_token = "TopSecretOmega99";
    let dbg_all = format!(
        "{:?} {:?} {:?} {:?}",
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: format!("/{secret_token}"),
            folder_name: format!("{secret_token}_Child"),
            device_id: None,
            expected_session_id: None,
        },
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: format!("/{secret_token}"),
            new_name: format!("{secret_token}_Renamed"),
            device_id: None,
            expected_session_id: None,
        },
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: format!("/{secret_token}"),
            destination_folder_path: format!("/{secret_token}_Dest"),
            device_id: None,
            expected_session_id: None,
        },
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: format!("/{secret_token}"),
            recursive: true,
            device_id: None,
            expected_session_id: None,
        }
    );
    assert!(
        !dbg_all.contains(secret_token),
        "request Debug output must never leak plaintext paths or names"
    );

    let all_secret_tokens = [
        secret_token,
        "TopSecretAlpha",
        "Classified",
        "SecretNewName",
        "SecretDestDir",
    ];

    // (0) Unauthenticated session MUST fail closed on ALL 4 commands with `Unauthenticated`
    //     and ZERO plaintext path leakage.
    let unauth_state = env.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    spy.reset_metrics();
    for err in [
        create_workspace_folder_inner(
            &unauth_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("{secret_token}_Unauth"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
        rename_workspace_item_inner(
            &unauth_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/TopSecretAlpha/Classified.md".to_owned(),
                new_name: format!("{secret_token}_SecretNewName.md"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
        move_workspace_item_inner(
            &unauth_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/TopSecretAlpha/Classified.md".to_owned(),
                destination_folder_path: format!("/{secret_token}_SecretDestDir"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
        delete_workspace_item_inner(
            &unauth_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                target_path: format!("/TopSecretAlpha/{secret_token}_Classified.md"),
                recursive: false,
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: None,
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(
            matches!(err, DesktopError::NotAuthenticated(_)),
            "expected NotAuthenticated on logged-out DesktopAppState, got {err:?}"
        );
        assert_no_secret_leak(&err, &all_secret_tokens);
    }
    assert_eq!(spy.put_count(), 0);

    // (2) ViewOnly viewer MUST be denied on ALL 4 commands with `CapabilityDenied` and zero path leak.
    let viewer_state = env.build_desktop_state(viewer_cfg.path(), Arc::clone(&spy));
    let viewer_session_id = env
        .login_and_unlock(
            &viewer_state,
            "viewer@sec.veil.test",
            "ViewerSecPassword!2026",
            &viewer_totp,
            "dev_sec_viewer",
            "ViewerSecVault!2026",
        )
        .await;
    spy.reset_metrics();

    for err in [
        create_workspace_folder_inner(
            &viewer_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("{secret_token}_Create"),
                device_id: Some("dev_sec_viewer".to_owned()),
                expected_session_id: Some(viewer_session_id),
            },
        )
        .await
        .unwrap_err(),
        rename_workspace_item_inner(
            &viewer_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/TopSecretAlpha/Classified.md".to_owned(),
                new_name: format!("{secret_token}_SecretNewName.md"),
                device_id: Some("dev_sec_viewer".to_owned()),
                expected_session_id: Some(viewer_session_id),
            },
        )
        .await
        .unwrap_err(),
        move_workspace_item_inner(
            &viewer_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/TopSecretAlpha/Classified.md".to_owned(),
                destination_folder_path: format!("/{secret_token}_SecretDestDir"),
                device_id: Some("dev_sec_viewer".to_owned()),
                expected_session_id: Some(viewer_session_id),
            },
        )
        .await
        .unwrap_err(),
        delete_workspace_item_inner(
            &viewer_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                target_path: format!("/TopSecretAlpha/{secret_token}_Classified.md"),
                recursive: false,
                device_id: Some("dev_sec_viewer".to_owned()),
                expected_session_id: Some(viewer_session_id),
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(
            matches!(err, DesktopError::CapabilityDenied(_)),
            "expected CapabilityDenied for ViewOnly viewer, got {err:?}"
        );
        assert_no_secret_leak(&err, &all_secret_tokens);
    }
    assert_eq!(spy.put_count(), 0);

    // (3) Locked vault MUST fail closed on ALL 4 commands with `VaultLocked` and zero path leak.
    let owner_state = env.build_desktop_state(owner_cfg.path(), Arc::clone(&spy));
    env.advance_totp_window();
    let _ = owner_state
        .login(LoginRequest {
            email: "owner@sec.veil.test".to_owned(),
            password: SecretText::new("OwnerSecPassword!2026".to_owned()),
            totp_code: None,
        })
        .await
        .unwrap();
    let verified = owner_state
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(env.totp_code(&owner_totp)),
        })
        .await
        .unwrap();
    let owner_session_id = verified.session_id.unwrap();

    for err in [
        create_workspace_folder_inner(
            &owner_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("{secret_token}_Create"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        rename_workspace_item_inner(
            &owner_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/TopSecretAlpha/Classified.md".to_owned(),
                new_name: format!("{secret_token}_SecretNewName.md"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        move_workspace_item_inner(
            &owner_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/TopSecretAlpha/Classified.md".to_owned(),
                destination_folder_path: format!("/{secret_token}_SecretDestDir"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        delete_workspace_item_inner(
            &owner_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                target_path: format!("/TopSecretAlpha/{secret_token}_Classified.md"),
                recursive: false,
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(
            matches!(err, DesktopError::VaultLocked(_)),
            "expected VaultLocked, got {err:?}"
        );
        assert_no_secret_leak(&err, &all_secret_tokens);
    }

    // Unlock vault for remaining continuity & step-up checks.
    owner_state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new("OwnerSecVault!2026".to_owned()),
            device_id: Some("dev_sec_owner".to_owned()),
        })
        .await
        .unwrap();

    // (4) Mismatched `expected_session_id` MUST fail closed on ALL 4 commands with zero leak.
    let bogus_sid = uuid::Uuid::new_v4();
    for err in [
        create_workspace_folder_inner(
            &owner_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("{secret_token}_Create"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(bogus_sid),
            },
        )
        .await
        .unwrap_err(),
        rename_workspace_item_inner(
            &owner_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/TopSecretAlpha/Classified.md".to_owned(),
                new_name: format!("{secret_token}_SecretNewName.md"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(bogus_sid),
            },
        )
        .await
        .unwrap_err(),
        move_workspace_item_inner(
            &owner_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/TopSecretAlpha/Classified.md".to_owned(),
                destination_folder_path: format!("/{secret_token}_SecretDestDir"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(bogus_sid),
            },
        )
        .await
        .unwrap_err(),
        delete_workspace_item_inner(
            &owner_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                target_path: format!("/TopSecretAlpha/{secret_token}_Classified.md"),
                recursive: false,
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(bogus_sid),
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(
            matches!(err, DesktopError::SessionLocked(_)),
            "expected SessionLocked for mismatched expected_session_id, got {err:?}"
        );
        assert_no_secret_leak(&err, &all_secret_tokens);
    }

    // (5) Expired TOTP step-up MUST fail closed on ALL 4 commands with `TotpRequired` & zero leak.
    env.clock.advance_secs(301);
    for err in [
        create_workspace_folder_inner(
            &owner_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: format!("{secret_token}_Create"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        rename_workspace_item_inner(
            &owner_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                current_path: "/TopSecretAlpha/Classified.md".to_owned(),
                new_name: format!("{secret_token}_SecretNewName.md"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        move_workspace_item_inner(
            &owner_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                source_path: "/TopSecretAlpha/Classified.md".to_owned(),
                destination_folder_path: format!("/{secret_token}_SecretDestDir"),
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
        delete_workspace_item_inner(
            &owner_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::File,
                target_path: format!("/TopSecretAlpha/{secret_token}_Classified.md"),
                recursive: false,
                device_id: Some("dev_sec_owner".to_owned()),
                expected_session_id: Some(owner_session_id),
            },
        )
        .await
        .unwrap_err(),
    ] {
        assert!(
            matches!(err, DesktopError::TotpRequired(_)),
            "expected TotpRequired after step-up expiry, got {err:?}"
        );
        assert_no_secret_leak(&err, &all_secret_tokens);
    }

    // Re-verify fresh step-up.
    env.refresh_step_up(&owner_state, &owner_totp).await;

    // (6) Mid-`.await` workspace switch continuity check fails closed on ALL 4 commands with
    //     ZERO writes and ZERO secret path leakage.
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let arm_switch_hook = || {
        let state_for_switch = Arc::clone(&owner_state);
        let sync_for_switch = Arc::clone(&sync_mgr);
        let ws_for_switch = ws_id.clone();
        spy.reset_metrics();
        spy.on_next_get_blob(move || {
            let _ = sync_for_switch.switch_workspace(
                &state_for_switch,
                SwitchWorkspaceRequest {
                    target_workspace_id: Some(ws_for_switch),
                },
            );
        });
    };

    arm_switch_hook();
    let sw_create = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: format!("{secret_token}_Create"),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(sw_create, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&sw_create, &all_secret_tokens);

    arm_switch_hook();
    let sw_rename = rename_workspace_item_inner(
        &owner_state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/TopSecretAlpha/Classified.md".to_owned(),
            new_name: format!("{secret_token}_SecretNewName.md"),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(sw_rename, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&sw_rename, &all_secret_tokens);

    arm_switch_hook();
    let sw_move = move_workspace_item_inner(
        &owner_state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/TopSecretAlpha/Classified.md".to_owned(),
            destination_folder_path: "/".to_owned(),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(sw_move, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&sw_move, &all_secret_tokens);

    arm_switch_hook();
    let sw_delete = delete_workspace_item_inner(
        &owner_state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/TopSecretAlpha/Classified.md".to_owned(),
            recursive: false,
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(sw_delete, DesktopError::SessionLocked(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&sw_delete, &all_secret_tokens);

    // (7) Degraded display-protection continuity check fails closed mid-`.await` on ALL 4 commands
    //     with ZERO writes and ZERO path leakage.
    let arm_display_degrade_hook = || {
        let dp_mgr = Arc::new(
            DisplayProtectionManager::new(DisplayProtectionConfig {
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "linux".to_owned(),
                ..DisplayProtectionConfig::default()
            })
            .unwrap(),
        );
        owner_state.attach_display_protection(Arc::clone(&dp_mgr));
        spy.reset_metrics();
        spy.on_next_get_blob(move || {
            let _ = dp_mgr.record_verification_failure(
                "main",
                "window_focused",
                "simulated display capture loss during mutation",
            );
        });
    };

    arm_display_degrade_hook();
    let dp_create = create_workspace_folder_inner(
        &owner_state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: format!("{secret_token}_Create"),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        dp_create,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&dp_create, &all_secret_tokens);

    arm_display_degrade_hook();
    let dp_rename = rename_workspace_item_inner(
        &owner_state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/TopSecretAlpha/Classified.md".to_owned(),
            new_name: format!("{secret_token}_SecretNewName.md"),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        dp_rename,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&dp_rename, &all_secret_tokens);

    arm_display_degrade_hook();
    let dp_move = move_workspace_item_inner(
        &owner_state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            source_path: "/TopSecretAlpha/Classified.md".to_owned(),
            destination_folder_path: "/".to_owned(),
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(dp_move, DesktopError::SecurityPolicyViolation(_)));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&dp_move, &all_secret_tokens);

    arm_display_degrade_hook();
    let dp_delete = delete_workspace_item_inner(
        &owner_state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id,
            item_kind: WorkspaceItemKind::File,
            target_path: "/TopSecretAlpha/Classified.md".to_owned(),
            recursive: false,
            device_id: Some("dev_sec_owner".to_owned()),
            expected_session_id: Some(owner_session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        dp_delete,
        DesktopError::SecurityPolicyViolation(_)
    ));
    assert_eq!(spy.put_count(), 0);
    assert_no_secret_leak(&dp_delete, &all_secret_tokens);
}

#[tokio::test]
async fn t2_tree_builder_dos_budgets_for_explicit_folders() {
    // 1. `try_build_workspace_tree_with_limits` enforces `max_nodes` and `max_path_bytes`
    //    for explicit `folders`.
    let make_sync_snapshot = || WorkspaceSyncSnapshotDto {
        workspace_id: Some("ws_budget".to_owned()),
        watching: false,
        state: SyncStatusKind::Synced,
        error_message: None,
        last_sequence: 0,
        last_event_timestamp_ms: None,
        blob_states: BTreeMap::new(),
        active_conflicts: BTreeMap::new(),
    };

    let many_folders_listing = WorkspaceEntriesDto {
        workspace_id: "ws_budget".to_owned(),
        display_name: "Budget Test".to_owned(),
        manifest_revision: 2,
        manifest_blob_id: "blob_manifest".to_owned(),
        access_mode: veil_cli::CapabilityAccessMode::Editable,
        entries: Vec::<WorkspaceEntryDto>::new(),
        folders: (0..20).map(|i| format!("/Dir{i}/Sub{i}")).collect(),
        unindexed_blobs: Vec::new(),
        wk_version: 1,
        wkek_stale: false,
        wkek_stale_reason: None,
        wkek_stale_since: None,
        caller_can_rotate_wkek: false,
        authority_seq: None,
        security_alert_code: None,
    };

    // Fits comfortably when budget is 100 nodes / 64 KiB.
    let ok_tree = try_build_workspace_tree_with_limits(
        &many_folders_listing,
        make_sync_snapshot(),
        0,
        100,
        64 * 1024,
    )
    .unwrap();
    assert_eq!(ok_tree.total_folders, 40);
    assert_eq!(ok_tree.total_files, 0);

    // Fails closed when `max_nodes` is exceeded by explicit folders.
    let node_budget_err = try_build_workspace_tree_with_limits(
        &many_folders_listing,
        make_sync_snapshot(),
        0,
        10,
        64 * 1024,
    )
    .unwrap_err();
    assert!(matches!(
        node_budget_err,
        DesktopError::SecurityPolicyViolation(_)
    ));

    // Fails closed when `max_path_bytes` is exceeded by explicit folder paths.
    let path_budget_err = try_build_workspace_tree_with_limits(
        &many_folders_listing,
        make_sync_snapshot(),
        0,
        100,
        32,
    )
    .unwrap_err();
    assert!(matches!(
        path_budget_err,
        DesktopError::SecurityPolicyViolation(_)
    ));

    // 2. Creating an Office document or Wiki page colliding with an explicit empty folder
    //    fails closed with `Conflict` and ZERO storage writes.
    let fx = setup_editor_fixture("/Seed.md", b"# Seed\n").await;
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Conflict.docx".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "WikiDir.md".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    fx.spy.reset_metrics();
    let office_col = create_office_document_inner(
        &fx.state,
        CreateOfficeDocumentRequest {
            workspace_id: fx.ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Conflict".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(office_col, DesktopError::Conflict(_)));

    let wiki_col = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/WikiDir.md".to_owned(),
            initial_content: SecretText::new("# Colliding Wiki\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(wiki_col, DesktopError::Conflict(_)));
    assert_eq!(fx.spy.put_count(), 0);

    // 3. `MAX_WORKSPACE_MANIFEST_FOLDERS` (`FolderCountExceeded`) boundary enforcement on
    //    `WorkspaceManifest::add_folder`.
    let limit_ws =
        CryptoWsId::parse("ws_1111111111111111111111111111111111111111111111111111111111111111")
            .unwrap();
    let now = Utc::now();
    let mut full_manifest = WorkspaceManifest {
        workspace_id: limit_ws,
        display_name: "Folder Cap Test".to_owned(),
        revision: 1,
        created_at: now,
        modified_at: now,
        entries: BTreeMap::new(),
        folders: (0..MAX_WORKSPACE_MANIFEST_FOLDERS)
            .map(|i| format!("/f{i}"))
            .collect(),
        custom_attributes: BTreeMap::new(),
        key_chain: Vec::new(),
    };
    full_manifest.validate().unwrap();
    let cap_err = full_manifest.add_folder("/overflow_folder").unwrap_err();
    assert_eq!(cap_err, ManifestMutationError::FolderCountExceeded);
    assert_eq!(full_manifest.folders.len(), MAX_WORKSPACE_MANIFEST_FOLDERS);
    assert!(!full_manifest.folders.contains("/overflow_folder"));
}

// ============================================================================
// TIER 3 — CROSS-FEATURE PAIRWISE INTERACTIONS
// ============================================================================

#[tokio::test]
async fn t3_lifecycle_empty_folder_create_doc_open_rename_ancestor_save_move_delete() {
    let fx = setup_editor_fixture("/Baseline.md", b"# Baseline\n").await;
    let initial_listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    let manifest_blob_id = initial_listing.manifest_blob_id.clone();

    // 1. Create empty nested folder `/Projects/Apollo/Specs` and destination `/Released`.
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Projects/Apollo/Specs".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Released".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    // 2. Create a markdown document inside the empty nested folder and open it for editing.
    let doc = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Projects/Apollo/Specs/Design.md".to_owned(),
            initial_content: SecretText::new("# Apollo v1\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&fx.state);
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&fx.state);
    let opened = editor_io
        .open_editable_document(
            &fx.state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: fx.ws_id.clone(),
                resource_id: doc.resource_id.clone(),
                device_id: Some(fx.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(fx.session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    // 3. Rename ancestor folder `/Projects/Apollo` -> `/Projects/Artemis` WHILE document is open!
    rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Projects/Apollo".to_owned(),
            new_name: "Artemis".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    // 4. Edit and save open document -> MUST write to `/Projects/Artemis/Specs/Design.md` and
    //    MUST NOT recreate `/Projects/Apollo/Specs/Design.md`!
    editor
        .apply_edit(
            &fx.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Artemis v2 saved after ancestor rename\n".to_owned(),
                },
            },
        )
        .unwrap();
    fx.env.refresh_step_up(&fx.state, &fx.totp).await;
    let save1 = editor_io
        .save_document(
            &fx.state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(fx.passphrase.clone())),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    let after_save1 = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert_ne!(
        save1.opaque_blob_id, doc.opaque_blob_id,
        "rotated save1 must allocate a fresh opaque blob ID"
    );
    let artemis_entry = after_save1
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Projects/Artemis/Specs/Design.md")
        .expect("saved doc must appear at /Projects/Artemis/Specs/Design.md");
    assert_eq!(artemis_entry.opaque_blob_id, save1.opaque_blob_id);
    assert!(
        !after_save1
            .entries
            .iter()
            .any(|e| e.virtual_path.contains("Apollo")),
        "saving after ancestor rename MUST NOT recreate old /Projects/Apollo path"
    );

    // 5. Move parent subtree `/Projects/Artemis` into `/Released` WHILE document is STILL open!
    move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Projects/Artemis".to_owned(),
            destination_folder_path: "/Released".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    // 6. Save AGAIN after subtree move -> MUST land at `/Released/Artemis/Specs/Design.md`!
    editor
        .apply_edit(
            &fx.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Artemis v3 saved after subtree move\n".to_owned(),
                },
            },
        )
        .unwrap();
    fx.env.refresh_step_up(&fx.state, &fx.totp).await;
    let save2 = editor_io
        .save_document(
            &fx.state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: doc_id,
                passphrase: Some(SecretText::new(fx.passphrase.clone())),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_ne!(
        save2.opaque_blob_id, save1.opaque_blob_id,
        "rotated save2 must allocate a fresh opaque blob ID distinct from save1"
    );

    let after_save2 = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    let released_entry = after_save2
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Released/Artemis/Specs/Design.md")
        .expect("saved doc must land at /Released/Artemis/Specs/Design.md");
    assert_eq!(released_entry.opaque_blob_id, save2.opaque_blob_id);
    assert!(
        !after_save2
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Projects/Artemis/Specs/Design.md")
    );

    // 6b. Re-open the saved document from `/Released/Artemis/Specs/Design.md` and assert the
    //     edited plaintext body round-trips cleanly from the moved path!
    let reopened = editor_io
        .open_editable_document(
            &fx.state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: fx.ws_id.clone(),
                resource_id: doc.resource_id.clone(),
                device_id: Some(fx.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(fx.session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        reopened.document.virtual_path,
        "/Released/Artemis/Specs/Design.md"
    );
    match &reopened.buffer.content {
        EditableDocumentContent::Markdown { text } => {
            assert_eq!(text, "# Artemis v3 saved after subtree move\n");
        }
        other => panic!("expected Markdown content on reopen, got {other:?}"),
    }
    editor_io
        .close_document(
            &fx.state,
            &editor,
            EditorIoCloseRequest {
                document_session_id: reopened.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();

    // 7. Recursively delete `/Released` and verify manifest + post-commit blob cleanup.
    fx.spy.reset_metrics();
    let deleted = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Released".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(deleted.deleted_file_count, 1);
    assert_eq!(deleted.deleted_folder_count, 3); // /Released, /Released/Artemis, /Released/Artemis/Specs
    assert_eq!(deleted.deleted_blob_count, 1);
    assert!(fx.spy.deleted_blobs().contains(&save2.opaque_blob_id));
    assert_eq!(fx.spy.deleted_blobs().len(), 2);

    let live_manifest_blob_id = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap()
        .manifest_blob_id;
    assert_ne!(live_manifest_blob_id, manifest_blob_id);
    let storage_ws = StorageWsId::new(&fx.ws_id).unwrap();
    let remaining_blobs: Vec<String> = fx
        .spy
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert!(remaining_blobs.contains(&live_manifest_blob_id));
    assert!(!remaining_blobs.contains(&save2.opaque_blob_id));
}

#[tokio::test]
async fn t3_optimistic_concurrency_ifmatch_conflict_retry_under_crud() {
    let fx = setup_editor_fixture("/Seed.md", b"# Seed\n").await;

    // 1. Compatible concurrent manifest update between read and commit:
    //    concurrent writer creates `/ConcurrentSibling`, while our call creates `/MyFolder`.
    //    `IfMatch` conflict triggers retry, re-reads fresh manifest, preserves BOTH folders!
    let state_bg = Arc::clone(&fx.state);
    let ws_bg = fx.ws_id.clone();
    let dev_bg = fx.device_id.clone();
    let sid_bg = fx.session_id;
    fx.spy.reset_metrics();
    fx.spy.inject_conflicts(1);
    fx.spy.on_next_conflict(async move {
        create_workspace_folder_inner(
            &state_bg,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_bg,
                parent_folder_path: "/".to_owned(),
                folder_name: "ConcurrentSibling".to_owned(),
                device_id: Some(dev_bg),
                expected_session_id: Some(sid_bg),
            },
        )
        .await
        .unwrap();
    });

    let created = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "MyFolder".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(created.folder_path, "/MyFolder");
    assert!(
        fx.spy.put_count() >= 3,
        "expected initial failed put + background put + retry put"
    );

    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(listing.folders.contains(&"/ConcurrentSibling".to_owned()));
    assert!(listing.folders.contains(&"/MyFolder".to_owned()));

    // 2. Incompatible concurrent mutation making an empty folder non-empty BEFORE retry of
    //    non-recursive delete -> retry MUST re-validate and fail closed with `FolderNotEmpty`!
    let state_bg2 = Arc::clone(&fx.state);
    let ws_bg2 = fx.ws_id.clone();
    let dev_bg2 = fx.device_id.clone();
    let sid_bg2 = fx.session_id;
    fx.spy.reset_metrics();
    fx.spy.inject_conflicts(1);
    fx.spy.on_next_conflict(async move {
        create_workspace_folder_inner(
            &state_bg2,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_bg2,
                parent_folder_path: "/MyFolder".to_owned(),
                folder_name: "SurpriseChild".to_owned(),
                device_id: Some(dev_bg2),
                expected_session_id: Some(sid_bg2),
            },
        )
        .await
        .unwrap();
    });

    let del_err = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/MyFolder".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        del_err,
        DesktopError::FolderNotEmpty {
            child_file_count: 0,
            child_folder_count: 1,
            restricted_file_count: 0,
        }
    ));

    // 3. Concurrent collision during rename: concurrent writer creates `/TargetName` before retry
    //    -> rename MUST fail closed with `Conflict`!
    let state_bg3 = Arc::clone(&fx.state);
    let ws_bg3 = fx.ws_id.clone();
    let dev_bg3 = fx.device_id.clone();
    let sid_bg3 = fx.session_id;
    fx.spy.reset_metrics();
    fx.spy.inject_conflicts(1);
    fx.spy.on_next_conflict(async move {
        create_workspace_folder_inner(
            &state_bg3,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_bg3,
                parent_folder_path: "/".to_owned(),
                folder_name: "TargetName".to_owned(),
                device_id: Some(dev_bg3),
                expected_session_id: Some(sid_bg3),
            },
        )
        .await
        .unwrap();
    });

    let rename_err = rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/ConcurrentSibling".to_owned(),
            new_name: "TargetName".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(rename_err, DesktopError::Conflict(_)));

    // 4. Retry exhaustion (`>= 4` consecutive genuine `InMemoryBlobStore` ETag conflicts):
    //    MUST fail closed cleanly with ZERO manifest corruption!
    fx.spy.reset_metrics();
    fx.spy.inject_conflicts(5);
    for idx in 0..5usize {
        let state_ex = Arc::clone(&fx.state);
        let ws_ex = fx.ws_id.clone();
        let dev_ex = fx.device_id.clone();
        let sid_ex = fx.session_id;
        fx.spy.on_next_conflict(async move {
            create_workspace_folder_inner(
                &state_ex,
                CreateWorkspaceFolderRequest {
                    workspace_id: ws_ex,
                    parent_folder_path: "/".to_owned(),
                    folder_name: format!("Contender{idx}"),
                    device_id: Some(dev_ex),
                    expected_session_id: Some(sid_ex),
                },
            )
            .await
            .unwrap();
        });
    }
    let exhausted_err = create_workspace_folder_inner(
        &fx.state,
        CreateWorkspaceFolderRequest {
            workspace_id: fx.ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "ExhaustedFolder".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(
        exhausted_err.is_conflict(),
        "expected conflict error on retry exhaustion, got {exhausted_err:?}"
    );
    assert_no_secret_leak(&exhausted_err, &["ExhaustedFolder"]);

    // Manifest remains valid & uncorrupted: all 4 contenders committed, `/ExhaustedFolder` absent.
    let post_exhaust = read_raw_manifest(&fx).await;
    post_exhaust.validate().unwrap();
    assert!(!post_exhaust.folders.contains("/ExhaustedFolder"));
    for idx in 0..4usize {
        assert!(post_exhaust.folders.contains(&format!("/Contender{idx}")));
    }
}

// ============================================================================
// TIER 4 — REAL-WORLD APPLICATION SCENARIOS
// ============================================================================

#[tokio::test]
async fn t4_q4_finance_board_package_reorganization() {
    let fx = setup_editor_fixture("/Charter.md", b"# Finance Charter\n").await;
    let sync_mgr = Arc::new(WorkspaceSyncManager::new());

    // CFO scaffolds Q4 board hierarchy (empty + populated folders, zero Readme.md).
    for path in [
        "Finance/2026/Q4/Drafts",
        "Finance/2026/Q4/Appendix",
        "BoardArchive/2026",
    ] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: path.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }

    let deck = create_office_document_inner(
        &fx.state,
        CreateOfficeDocumentRequest {
            workspace_id: fx.ws_id.clone(),
            folder_path: "/Finance/2026/Q4/Drafts".to_owned(),
            title: "BoardDeck".to_owned(),
            format: OfficeDocumentFormat::Pptx,
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let model = create_office_document_inner(
        &fx.state,
        CreateOfficeDocumentRequest {
            workspace_id: fx.ws_id.clone(),
            folder_path: "/Finance/2026/Q4/Drafts".to_owned(),
            title: "RevenueModel".to_owned(),
            format: OfficeDocumentFormat::Xlsx,
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let scratch = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Finance/2026/Q4/ScratchNotes.md".to_owned(),
            initial_content: SecretText::new("# Scratch\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Rename `/Finance/2026/Q4/Drafts` -> `Final` and move `/Finance/2026/Q4` -> `/BoardArchive/2026/Q4`.
    rename_workspace_item_inner(
        &fx.state,
        RenameWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Finance/2026/Q4/Drafts".to_owned(),
            new_name: "Final".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Finance/2026/Q4".to_owned(),
            destination_folder_path: "/BoardArchive/2026".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    // Verify `resource_id` continuity and empty folder `/BoardArchive/2026/Q4/Appendix` survived.
    let listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert_eq!(
        listing
            .entries
            .iter()
            .find(|e| e.virtual_path == "/BoardArchive/2026/Q4/Final/BoardDeck.pptx")
            .unwrap()
            .resource_id
            .as_deref(),
        Some(deck.resource_id.as_str())
    );
    assert_eq!(
        listing
            .entries
            .iter()
            .find(|e| e.virtual_path == "/BoardArchive/2026/Q4/Final/RevenueModel.xlsx")
            .unwrap()
            .resource_id
            .as_deref(),
        Some(model.resource_id.as_str())
    );
    assert!(
        listing
            .folders
            .contains(&"/BoardArchive/2026/Q4/Appendix".to_owned())
    );
    assert!(listing.folders.contains(&"/Finance/2026".to_owned()));

    // Non-empty delete refusal on `/Finance` (contains `/Finance/2026`), followed by recursive delete.
    let refusal = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Finance".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        refusal,
        DesktopError::FolderNotEmpty {
            child_file_count: 0,
            child_folder_count: 1,
            restricted_file_count: 0,
        }
    ));

    delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Finance".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();

    // Delete scratch notes file and confirm blob removed from blind storage.
    fx.spy.reset_metrics();
    delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/BoardArchive/2026/Q4/ScratchNotes.md".to_owned(),
            recursive: false,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert!(fx.spy.deleted_blobs().contains(&scratch.opaque_blob_id));
    assert_eq!(fx.spy.deleted_blobs().len(), 2);

    let (sink, _rx) = ChannelSyncEventSink::channel();
    let tree = sync_mgr
        .browse_workspace_tree(
            &fx.state,
            BrowseWorkspaceRequest {
                workspace_id: fx.ws_id.clone(),
                passphrase: None,
                device_id: Some(fx.device_id.clone()),
            },
            sink,
        )
        .await
        .unwrap();
    assert!(find_folder_node(&tree.nodes, "/Finance").is_none());
    assert!(find_folder_node(&tree.nodes, "/BoardArchive/2026/Q4/Appendix").is_some());
    assert_eq!(tree.total_files, 3); // Charter.md, BoardDeck.pptx, RevenueModel.xlsx
}

#[tokio::test]
async fn t4_legal_discovery_nested_archive_and_readonly_auditor() {
    let env = E2eServerEnv::spawn().await;
    let mut admin = env.bootstrap_admin().await;

    let counsel_cfg = tempfile::tempdir().unwrap();
    let (counsel_uid, counsel_totp) = env
        .provision_user(
            counsel_cfg.path(),
            "counsel@legal.veil.test",
            "CounselPassword!2026",
            "dev_legal_counsel",
            "CounselVault!2026",
        )
        .await;
    let auditor_cfg = tempfile::tempdir().unwrap();
    let (auditor_uid, auditor_totp) = env
        .provision_user(
            auditor_cfg.path(),
            "auditor@legal.veil.test",
            "AuditorPassword!2026",
            "dev_legal_auditor",
            "AuditorVault!2026",
        )
        .await;

    let ws_id = env
        .create_workspace(
            counsel_cfg.path(),
            &counsel_totp,
            "CounselVault!2026",
            "Matter 2026-042",
        )
        .await;
    env.assign_role(&mut admin, &ws_id, &counsel_uid, "owner")
        .await;
    env.assign_role(&mut admin, &ws_id, &auditor_uid, "viewer")
        .await;
    env.seed_file_via_cli(
        counsel_cfg.path(),
        &counsel_totp,
        "CounselVault!2026",
        &ws_id,
        "/Intake/CaseBrief.md",
        b"# Case Brief\n",
    )
    .await;
    env.grant_workspace_manifest_access(
        counsel_cfg.path(),
        &counsel_totp,
        "CounselVault!2026",
        &ws_id,
        &auditor_uid,
    )
    .await;

    let mem_store = InMemoryBlobStore::new();
    env.import_sync_root_to_memory(&ws_id, &mem_store).await;
    let spy = Arc::new(E2eStorageSpy::new(mem_store));

    let counsel_state = env.build_desktop_state(counsel_cfg.path(), Arc::clone(&spy));
    let counsel_session_id = env
        .login_and_unlock(
            &counsel_state,
            "counsel@legal.veil.test",
            "CounselPassword!2026",
            &counsel_totp,
            "dev_legal_counsel",
            "CounselVault!2026",
        )
        .await;

    // Counsel builds nested discovery production folders, adds exhibits, and reorganizes.
    for path in [
        "Discovery/Exhibits/Privileged",
        "Discovery/Exhibits/Redacted",
        "Production/Vol01",
    ] {
        create_workspace_folder_inner(
            &counsel_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: path.to_owned(),
                device_id: Some("dev_legal_counsel".to_owned()),
                expected_session_id: Some(counsel_session_id),
            },
        )
        .await
        .unwrap();
    }
    let exhibit = create_office_document_inner(
        &counsel_state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/Discovery/Exhibits/Redacted".to_owned(),
            title: "ExhibitA".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some("dev_legal_counsel".to_owned()),
            expected_session_id: Some(counsel_session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Move `/Discovery/Exhibits` -> `/Production/Vol01/Exhibits` and rename `Redacted` -> `Produced`.
    move_workspace_item_inner(
        &counsel_state,
        MoveWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Discovery/Exhibits".to_owned(),
            destination_folder_path: "/Production/Vol01".to_owned(),
            device_id: Some("dev_legal_counsel".to_owned()),
            expected_session_id: Some(counsel_session_id),
        },
    )
    .await
    .unwrap();
    rename_workspace_item_inner(
        &counsel_state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            current_path: "/Production/Vol01/Exhibits/Redacted".to_owned(),
            new_name: "Produced".to_owned(),
            device_id: Some("dev_legal_counsel".to_owned()),
            expected_session_id: Some(counsel_session_id),
        },
    )
    .await
    .unwrap();

    // External read-only auditor logs in and browses full nested tree (including empty
    // `/Production/Vol01/Exhibits/Privileged` and preserved `/Discovery`).
    let auditor_state = env.build_desktop_state(auditor_cfg.path(), Arc::clone(&spy));
    let auditor_session_id = env
        .login_and_unlock(
            &auditor_state,
            "auditor@legal.veil.test",
            "AuditorPassword!2026",
            &auditor_totp,
            "dev_legal_auditor",
            "AuditorVault!2026",
        )
        .await;

    let sync_mgr = Arc::new(WorkspaceSyncManager::new());
    let (sink, _rx) = ChannelSyncEventSink::channel();
    let auditor_tree = sync_mgr
        .browse_workspace_tree(
            &auditor_state,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                passphrase: None,
                device_id: Some("dev_legal_auditor".to_owned()),
            },
            sink,
        )
        .await
        .unwrap();
    assert!(
        find_folder_node(&auditor_tree.nodes, "/Production/Vol01/Exhibits/Privileged").is_some()
    );
    assert!(find_folder_node(&auditor_tree.nodes, "/Discovery").is_some());
    let exhibited = auditor_tree
        .entries
        .iter()
        .find(|e| e.virtual_path == "/Production/Vol01/Exhibits/Produced/ExhibitA.docx")
        .unwrap();
    assert_eq!(
        exhibited.resource_id.as_deref(),
        Some(exhibit.resource_id.as_str())
    );

    // Every mutating operation attempted by the external auditor MUST fail closed!
    spy.reset_metrics();
    assert!(matches!(
        create_workspace_folder_inner(
            &auditor_state,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_id.clone(),
                parent_folder_path: "/Production".to_owned(),
                folder_name: "Tamper".to_owned(),
                device_id: Some("dev_legal_auditor".to_owned()),
                expected_session_id: Some(auditor_session_id),
            },
        )
        .await,
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert!(matches!(
        rename_workspace_item_inner(
            &auditor_state,
            RenameWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                current_path: "/Production".to_owned(),
                new_name: "Tampered".to_owned(),
                device_id: Some("dev_legal_auditor".to_owned()),
                expected_session_id: Some(auditor_session_id),
            },
        )
        .await,
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert!(matches!(
        move_workspace_item_inner(
            &auditor_state,
            MoveWorkspaceItemRequest {
                workspace_id: ws_id.clone(),
                item_kind: WorkspaceItemKind::Folder,
                source_path: "/Production/Vol01".to_owned(),
                destination_folder_path: "/".to_owned(),
                device_id: Some("dev_legal_auditor".to_owned()),
                expected_session_id: Some(auditor_session_id),
            },
        )
        .await,
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert!(matches!(
        delete_workspace_item_inner(
            &auditor_state,
            DeleteWorkspaceItemRequest {
                workspace_id: ws_id,
                item_kind: WorkspaceItemKind::Folder,
                target_path: "/Production".to_owned(),
                recursive: true,
                device_id: Some("dev_legal_auditor".to_owned()),
                expected_session_id: Some(auditor_session_id),
            },
        )
        .await,
        Err(DesktopError::CapabilityDenied(_))
    ));
    assert_eq!(spy.put_count(), 0);
}

#[tokio::test]
async fn t4_engineering_multi_client_concurrent_edit_move_and_teardown() {
    let fx = setup_editor_fixture("/README-Workspace.md", b"# Engineering Hub\n").await;

    // Create `/Eng/RFCs` and `/Architecture`, plus two RFC docs and a shared-blob template copy.
    for path in ["Eng/RFCs/Accepted", "Architecture"] {
        create_workspace_folder_inner(
            &fx.state,
            CreateWorkspaceFolderRequest {
                workspace_id: fx.ws_id.clone(),
                parent_folder_path: "/".to_owned(),
                folder_name: path.to_owned(),
                device_id: Some(fx.device_id.clone()),
                expected_session_id: Some(fx.session_id),
            },
        )
        .await
        .unwrap();
    }
    let rfc1 = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Eng/RFCs/Accepted/RFC-001.md".to_owned(),
            initial_content: SecretText::new("# RFC-001 Nested Folders\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let template_doc = wiki_create_page_inner(
        &fx.state,
        CreateWikiPageRequest {
            workspace_id: fx.ws_id.clone(),
            virtual_path: "/Eng/RFCs/Template.md".to_owned(),
            initial_content: SecretText::new("# RFC Template\n".to_owned()),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let shared_template_blob = OpaqueBlobName::parse(&template_doc.opaque_blob_id).unwrap();
    mutate_raw_manifest(&fx, move |manifest| {
        manifest
            .record_entry("/SharedTemplateCopy.md", shared_template_blob)
            .unwrap();
    })
    .await;

    // Simulate a second concurrent client creating `/Eng/Runbooks` while primary client moves
    // `/Eng/RFCs` -> `/Architecture/RFCs` (triggers `IfMatch` CAS retry).
    let state_peer = Arc::clone(&fx.state);
    let ws_peer = fx.ws_id.clone();
    let dev_peer = fx.device_id.clone();
    let sid_peer = fx.session_id;
    fx.spy.reset_metrics();
    fx.spy.inject_conflicts(1);
    fx.spy.on_next_conflict(async move {
        create_workspace_folder_inner(
            &state_peer,
            CreateWorkspaceFolderRequest {
                workspace_id: ws_peer,
                parent_folder_path: "/Eng".to_owned(),
                folder_name: "Runbooks".to_owned(),
                device_id: Some(dev_peer),
                expected_session_id: Some(sid_peer),
            },
        )
        .await
        .unwrap();
    });

    let moved = move_workspace_item_inner(
        &fx.state,
        MoveWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            source_path: "/Eng/RFCs".to_owned(),
            destination_folder_path: "/Architecture".to_owned(),
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(moved.destination_path, "/Architecture/RFCs");

    // Both concurrent client's `/Eng/Runbooks` and primary client's `/Architecture/RFCs` coexist.
    let mid_listing = fx
        .state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: fx.ws_id.clone(),
            passphrase: None,
            device_id: Some(fx.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(mid_listing.folders.contains(&"/Eng/Runbooks".to_owned()));
    assert!(
        mid_listing
            .entries
            .iter()
            .any(|e| e.virtual_path == "/Architecture/RFCs/Accepted/RFC-001.md")
    );

    // Recursive teardown of `/Architecture` MUST delete `RFC-001.md`'s unique blob while
    // PRESERVING `Template.md`'s shared blob (still referenced by `/SharedTemplateCopy.md`)!
    fx.spy.reset_metrics();
    let teardown = delete_workspace_item_inner(
        &fx.state,
        DeleteWorkspaceItemRequest {
            workspace_id: fx.ws_id.clone(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Architecture".to_owned(),
            recursive: true,
            device_id: Some(fx.device_id.clone()),
            expected_session_id: Some(fx.session_id),
        },
    )
    .await
    .unwrap();
    assert_eq!(teardown.deleted_file_count, 2);
    assert_eq!(teardown.deleted_folder_count, 3);
    assert_eq!(teardown.deleted_blob_count, 1);
    assert!(fx.spy.deleted_blobs().contains(&rfc1.opaque_blob_id));
    assert!(
        !fx.spy
            .deleted_blobs()
            .contains(&template_doc.opaque_blob_id)
    );
    assert_eq!(fx.spy.deleted_blobs().len(), 2);

    // Verify shared template blob is STILL present in blind storage and manifest validates cleanly!
    let storage_ws = StorageWsId::new(&fx.ws_id).unwrap();
    let blobs: BTreeSet<String> = fx
        .spy
        .list_blobs(&storage_ws)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.id.as_str().to_owned())
        .collect();
    assert!(blobs.contains(&template_doc.opaque_blob_id));

    // Also verify `WorkspaceManifest::delete_item` returns typed `FolderNotEmpty` directly
    // at the `veil-crypto` contract level on the final manifest.
    let mut final_manifest = read_raw_manifest(&fx).await;
    let crypto_err = final_manifest
        .delete_item(ManifestItemKind::Folder, "/Eng", false)
        .unwrap_err();
    assert_eq!(
        crypto_err,
        ManifestMutationError::FolderNotEmpty {
            child_file_count: 0,
            child_folder_count: 1,
            restricted_file_count: 0,
        }
    );
}
