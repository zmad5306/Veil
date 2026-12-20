//! End-to-end integration tests for Story #98: Nextcloud Collectives-compatible
//! Markdown Wiki (`Editable` + `ViewOnly` `.md`/`.markdown`, Collectives tree,
//! `+ New Page`, `+ New Subpage` with atomic leaf promotion `Guide.md` -> `Guide/Readme.md`,
//! subsequent key-rotating save, `#44` watermark fail-closed, expiry/display-protection
//! enforcement, storage-backend agnosticism, and zero plaintext on disk).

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
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tauri::ipc::{InvokeResponseBody, IpcResponse as _};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    CreateWikiPageRequest, CreateWikiSubpageRequest, DesktopAppState, DesktopError,
    DesktopRuntimeConfig, DisplayProtectionConfig, DisplayProtectionEnforcement,
    DisplayProtectionManager, EditableDocumentContent, EditableDocumentFormat,
    EditorApplyEditRequest, EditorEditOperation, EditorIoCloseRequest, EditorIoOpenRequest,
    EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest,
    GetDocumentWatermarkSpecRequest, ListWorkspaceEntriesRequest, LoginRequest,
    OpenDocumentSessionRequest, ParseActiveWikiDocumentRequest, ReportWatermarkFailClosedRequest,
    VerifyTotpRequest, ViewOnlyDocumentRequest, ViewOnlyFormat, ViewerState, WorkspaceSyncManager,
    attach_viewer_purge_hook, build_workspace_tree, close_view_only_document_inner,
    compute_wiki_breadcrumbs, fetch_view_only_payload_inner, open_view_only_descriptor_inner,
    report_watermark_fail_closed_inner, validate_embedded_security_configs, wiki_create_page_inner,
    wiki_create_subpage_inner, wiki_parse_active_document_inner,
};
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

const BOOTSTRAP_SECRET: &str = "veil-markdown-wiki-it-bootstrap-2026";

struct SpyStorageBackend<B: StorageBackend> {
    inner: B,
    put_calls: AtomicUsize,
    delete_calls: AtomicUsize,
}

impl<B: StorageBackend> SpyStorageBackend<B> {
    fn wrap(inner: B) -> Self {
        Self {
            inner,
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
        }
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

struct WikiTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    passphrases: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl WikiTestHarness {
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
            "wiki-it".to_owned(),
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

    #[allow(clippy::too_many_arguments)]
    async fn encrypt_restricted_fixture(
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
            "--restricted",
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

    fn build_desktop_stack<B: StorageBackend + 'static>(
        &self,
        desktop_cfg: &Path,
        backend: Arc<B>,
    ) -> (
        Arc<DesktopAppState>,
        Arc<EditorRuntimeManager>,
        Arc<EditorIoService>,
        Arc<ViewerState>,
    ) {
        let state = Arc::new(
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
                    keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap()
            .with_storage_backend(backend as Arc<dyn StorageBackend>),
        );
        let editor = Arc::new(
            EditorRuntimeManager::new_with_sandbox_posture(state.sandbox_posture_manager())
                .unwrap(),
        );
        let _ = editor.attach_to_desktop_state(&state);
        let editor_io = Arc::new(EditorIoService::new());
        let _ = editor_io.attach_to_desktop_state(&state);
        let viewer = Arc::new(ViewerState::new());
        let _ = attach_viewer_purge_hook(&state, &viewer);
        (state, editor, editor_io, viewer)
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        email: &str,
        password: &str,
        totp_secret: &str,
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
        verified.session_id.unwrap()
    }
}

#[tokio::test]
async fn editable_markdown_dot_markdown_create_promote_and_key_rotating_save_end_to_end() {
    validate_embedded_security_configs().unwrap();

    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_email = "owner@veil.test";
    let owner_pw = "OwnerStrongPassword!42";
    let owner_pass = "owner-keystore-pass-98";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            owner_email,
            owner_pw,
            "dev_owner_wiki",
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Engineering Collective")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;

    let sentinel_root = "VEIL_WIKI_SECRET_ROOT_SENTINEL_98";
    let sentinel_runbook = "VEIL_WIKI_SECRET_RUNBOOK_SENTINEL_98";
    let sentinel_edited = "VEIL_WIKI_SECRET_EDITED_SENTINEL_98";
    let sentinel_guide = "VEIL_WIKI_SECRET_GUIDE_PROMOTE_98";
    let sentinel_subpage = "VEIL_WIKI_SECRET_SUBPAGE_98";

    let _root_res = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "Readme.md",
            "/Readme.md",
            Some("text/markdown"),
            format!("# Welcome\n\n{sentinel_root}\n").as_bytes(),
        )
        .await;

    let runbook_res = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "Runbook.markdown",
            "/Engineering/Runbook.markdown",
            Some("text/plain"),
            format!(
                "---\ntitle: \"Incident Runbook\"\nemoji: \"🚨\"\ntags: [ops, sec]\n---\n# Runbook\n\n- [ ] Rotate keys ({sentinel_runbook})\n\n<script>alert(1)</script>\n[evil](javascript:alert(1))\n"
            )
            .as_bytes(),
        )
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let (state, editor, editor_io, _viewer) =
        harness.build_desktop_stack(owner_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_desktop(&state, owner_email, owner_pw, &owner_totp)
        .await;

    // 1. Verify workspace_browser builds Collectives wiki_tree with `.md` and `.markdown`.
    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_owner_wiki".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
        })
        .await
        .unwrap();
    let sync_mgr = WorkspaceSyncManager::new();
    let tree = build_workspace_tree(&listing, sync_mgr.snapshot(), 0);
    let wiki_tree = tree.wiki_tree.as_ref().expect("wiki_tree populated");
    assert_eq!(wiki_tree.total_pages, 2);
    assert_eq!(
        wiki_tree.root_page.as_ref().unwrap().virtual_path,
        "/Readme.md"
    );
    let crumbs = compute_wiki_breadcrumbs(wiki_tree, "/Engineering/Runbook.markdown");
    assert_eq!(crumbs.len(), 3);
    assert_eq!(crumbs[0].virtual_path.as_deref(), Some("/Readme.md"));

    // 2. Open `.markdown` with `text/plain` hint via EditorIoService (OS memory pipe + #44 watermark).
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: runbook_res.clone(),
                device_id: Some("dev_owner_wiki".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(opened.buffer.format, EditableDocumentFormat::Markdown);
    assert!(matches!(
        &opened.buffer.content,
        EditableDocumentContent::Markdown { text } if text.contains(sentinel_runbook)
    ));

    // 3. Edit Markdown via ReplaceText (no OOXML repack!) + parse active doc via IPC.
    let updated_md = format!(
        "---\ntitle: \"Incident Runbook\"\n---\n# Runbook\n\n> [!WARNING]\n> {sentinel_edited}\n\n- [x] Rotate keys\n<script>alert(1)</script>\n[bad](javascript:alert(1))\n"
    );
    let edited_buf = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: updated_md.clone(),
                },
            },
        )
        .unwrap();
    assert!(edited_buf.dirty);
    assert_eq!(edited_buf.format, EditableDocumentFormat::Markdown);

    let parsed = wiki_parse_active_document_inner(
        &state,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: opened.document.document_session_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    assert_eq!(parsed.display_title, "Incident Runbook");
    assert_eq!(parsed.blocked_external_count, 1);
    assert_eq!(parsed.toc.len(), 1);

    // 4. Save standard + Save & Rotate Key on `.markdown`.
    let saved = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: opened.document.document_session_id,
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                device_id: Some("dev_owner_wiki".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(saved.rotated);
    assert!(saved.nonce_refreshed);
    assert_eq!(saved.key_version, 2);

    // 5. Create leaf page `/Guides/Guide.md` via `wiki_create_page_inner` + collision rejection.
    let created_guide = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guides/Guide.md".to_owned(),
            initial_content: SecretText::new(format!("# Main Guide\n\n{sentinel_guide}\n")),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_owner_wiki".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(created_guide.virtual_path, "/Guides/Guide.md");

    let dup_err = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Guides/guide.md".to_owned(),
            initial_content: SecretText::new("# Dup\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_owner_wiki".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await;
    assert!(matches!(dup_err, Err(DesktopError::Conflict(_))));

    // Open `/Guides/Guide.md` before promoting to prove stale open session is closed & purged!
    let open_guide_before = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: created_guide.resource_id.clone(),
                device_id: Some("dev_owner_wiki".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(open_guide_before.document.virtual_path, "/Guides/Guide.md");

    // 6. Atomically promote leaf `/Guides/Guide.md` -> `/Guides/Guide/Readme.md` + `/Guides/Guide/Quickstart.md`.
    let promoted = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guides/Guide.md".to_owned(),
            subpage_title: "Quickstart".to_owned(),
            initial_content: SecretText::new(format!("# Quickstart\n\n{sentinel_subpage}\n")),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_owner_wiki".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(promoted.virtual_path, "/Guides/Guide/Quickstart.md");
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Guides/Guide.md"));
    assert_eq!(
        promoted.promoted_to.as_deref(),
        Some("/Guides/Guide/Readme.md")
    );
    assert_eq!(
        promoted.promoted_resource_id.as_deref(),
        Some(created_guide.resource_id.as_str())
    );
    assert_eq!(
        promoted.closed_stale_sessions, 1,
        "stale open session for promoted leaf resource must be purged"
    );

    // 7. Re-open promoted `/Guides/Guide/Readme.md`, edit, and perform a KEY-ROTATING SAVE
    //    proving `DocumentMetadata::virtual_path` was updated in-place and `/Guides/Guide.md` is NEVER resurrected!
    let reopened_promoted = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: created_guide.resource_id.clone(),
                device_id: Some("dev_owner_wiki".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        reopened_promoted.document.virtual_path,
        "/Guides/Guide/Readme.md"
    );
    assert_eq!(reopened_promoted.document.original_filename, "Readme.md");
    assert!(matches!(
        &reopened_promoted.buffer.content,
        EditableDocumentContent::Markdown { text } if text.contains(sentinel_guide)
    ));

    let _ = editor
        .apply_edit(
            &state,
            EditorApplyEditRequest {
                document_session_id: reopened_promoted.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: format!("# Promoted Guide v2\n\n{sentinel_guide}\n"),
                },
            },
        )
        .unwrap();
    let rotated_promoted = editor_io
        .save_document(
            &state,
            &editor,
            EditorSaveDocumentRequest {
                document_session_id: reopened_promoted.document.document_session_id,
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                device_id: Some("dev_owner_wiki".to_owned()),
                expected_session_id: Some(session_id),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(rotated_promoted.rotated);

    // 8. Creating a subpage under an EXISTING landing page does NOT double-nest!
    let sibling_sub = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guides/Guide/Readme.md".to_owned(),
            subpage_title: "Troubleshooting".to_owned(),
            initial_content: SecretText::new("# Troubleshooting\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_owner_wiki".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(sibling_sub.virtual_path, "/Guides/Guide/Troubleshooting.md");
    assert!(sibling_sub.promoted_from.is_none());

    // Confirm final WorkspaceManifest contains `/Guides/Guide/Readme.md` + subpages and NEVER `/Guides/Guide.md`!
    let final_listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_owner_wiki".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
        })
        .await
        .unwrap();
    let paths: Vec<&str> = final_listing
        .entries
        .iter()
        .map(|e| e.virtual_path.as_str())
        .collect();
    assert!(!paths.contains(&"/Guides/Guide.md"));
    assert!(paths.contains(&"/Guides/Guide/Readme.md"));
    assert!(paths.contains(&"/Guides/Guide/Quickstart.md"));
    assert!(paths.contains(&"/Guides/Guide/Troubleshooting.md"));

    // 9. Zero plaintext sentinels anywhere on blind storage or config directories!
    let sentinels = [
        sentinel_root,
        sentinel_runbook,
        sentinel_edited,
        sentinel_guide,
        sentinel_subpage,
    ];
    assert_zero_plaintext_fragments_on_disk(harness.sync_root.path(), &sentinels);
    assert_zero_plaintext_fragments_on_disk(owner_cfg.path(), &sentinels);
}

#[tokio::test]
async fn view_only_markdown_and_security_gates_fail_closed_with_zero_writes() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let viewer_cfg = tempfile::tempdir().unwrap();
    let viewer_pass = "viewer-pass-vo-98";

    let (viewer_uid, viewer_totp) = harness
        .provision_user(
            viewer_cfg.path(),
            "viewer_vo@veil.test",
            "ViewerPassword!98",
            "dev_viewer_vo",
            viewer_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(viewer_cfg.path(), &viewer_totp, "ReadOnly Wiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &viewer_uid, "owner")
        .await;

    let md_body = "# Confidential Policy\n\n- [ ] Read only task\n";
    let doc_res = harness
        .encrypt_fixture(
            viewer_cfg.path(),
            &viewer_totp,
            viewer_pass,
            &ws_id,
            "Policy.md",
            "/Policy.md",
            Some("text/markdown"),
            md_body.as_bytes(),
        )
        .await;

    // Downgrade to real server-enforced `viewer` (ViewOnly capability) before desktop open!
    harness
        .assign_role(&mut admin, &ws_id, &viewer_uid, "viewer")
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let spy = Arc::new(SpyStorageBackend::wrap(nc));
    let (state, editor, editor_io, viewer) =
        harness.build_desktop_stack(viewer_cfg.path(), Arc::clone(&spy));
    let session_id = harness
        .login_desktop(
            &state,
            "viewer_vo@veil.test",
            "ViewerPassword!98",
            &viewer_totp,
        )
        .await;
    spy.reset_counts();

    // 1. ViewOnly capability MUST fail closed on edit/create/subpage with ZERO storage writes!
    let edit_denied = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: doc_res.clone(),
                device_id: Some("dev_viewer_vo".to_owned()),
                passphrase: Some(SecretText::new(viewer_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await;
    assert!(matches!(
        edit_denied,
        Err(DesktopError::CapabilityDenied(_) | DesktopError::Server { status: 403, .. })
    ));

    let create_denied = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Unauthorized.md".to_owned(),
            initial_content: SecretText::new("# Nope\n".to_owned()),
            passphrase: Some(SecretText::new(viewer_pass.to_owned())),
            device_id: Some("dev_viewer_vo".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        create_denied,
        Err(DesktopError::CapabilityDenied(_))
    ));

    let sub_denied = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Policy.md".to_owned(),
            subpage_title: "Nope".to_owned(),
            initial_content: SecretText::new("# Nope\n".to_owned()),
            passphrase: Some(SecretText::new(viewer_pass.to_owned())),
            device_id: Some("dev_viewer_vo".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await;
    assert!(matches!(sub_denied, Err(DesktopError::CapabilityDenied(_))));
    assert_eq!(spy.put_count(), 0);
    assert_eq!(spy.delete_count(), 0);

    // 2. Open in ViewOnly mode: raw binary IPC requires mandatory #44 watermark verification!
    let opened_doc = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: doc_res.clone(),
            device_id: Some("dev_viewer_vo".to_owned()),
            passphrase: Some(SecretText::new(viewer_pass.to_owned())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_doc.access_mode, CapabilityAccessMode::ViewOnly);
    let doc_id = opened_doc.document_session_id;

    let vo_req = ViewOnlyDocumentRequest {
        document_session_id: doc_id,
        expected_session_id: Some(session_id),
    };
    let desc = open_view_only_descriptor_inner(&state, &viewer, &vo_req).unwrap();
    assert_eq!(desc.format, ViewOnlyFormat::Markdown);
    assert_eq!(desc.renderer_kind, "markdown_wiki");

    // Before watermark verification: fetch and parse MUST fail closed when watermark_required!
    if opened_doc.watermark_required {
        assert!(fetch_view_only_payload_inner(&state, &viewer, &vo_req).is_err());
        assert!(
            wiki_parse_active_document_inner(
                &state,
                &editor,
                &ParseActiveWikiDocumentRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(session_id),
                },
            )
            .is_err()
        );
    }

    // Verify #44 watermark spec -> fetch & parse succeed!
    let _wm = state
        .watermark_state()
        .build_document_watermark_spec(
            &state,
            GetDocumentWatermarkSpecRequest {
                document_session_id: doc_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();

    let resp = fetch_view_only_payload_inner(&state, &viewer, &vo_req).unwrap();
    let raw_bytes = match resp.body().unwrap() {
        InvokeResponseBody::Raw(bytes) => bytes,
        InvokeResponseBody::Json(_) => panic!("expected raw binary IPC frame"),
    };
    assert_eq!(raw_bytes.as_slice(), md_body.as_bytes());

    let parsed = wiki_parse_active_document_inner(
        &state,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: doc_id,
            expected_session_id: Some(session_id),
        },
    )
    .unwrap();
    assert_eq!(parsed.display_title, "Confidential Policy");

    // 3. Runtime watermark tamper fail-closed latch blocks subsequent fetch & parse!
    report_watermark_fail_closed_inner(
        &state,
        &state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_id,
            reason: "tamper_detected".to_owned(),
        },
    )
    .unwrap();
    assert!(fetch_view_only_payload_inner(&state, &viewer, &vo_req).is_err());
    assert!(
        wiki_parse_active_document_inner(
            &state,
            &editor,
            &ParseActiveWikiDocumentRequest {
                document_session_id: doc_id,
                expected_session_id: Some(session_id),
            },
        )
        .is_err()
    );

    // 4. Display-capture protection loss blocks all access fail-closed!
    let dp = Arc::new(
        DisplayProtectionManager::new(DisplayProtectionConfig {
            enforcement: DisplayProtectionEnforcement::StrictFailClosed,
            ..DisplayProtectionConfig::default()
        })
        .unwrap(),
    );
    let _ = dp
        .record_verification_failure("main", "window_created", "simulated_capture_detected")
        .unwrap();
    state.attach_display_protection(dp);
    assert!(matches!(
        wiki_create_page_inner(
            &state,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: "/Blocked.md".to_owned(),
                initial_content: SecretText::new("# Blocked\n".to_owned()),
                passphrase: Some(SecretText::new(viewer_pass.to_owned())),
                device_id: Some("dev_viewer_vo".to_owned()),
                expected_session_id: Some(session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // Clean close & verify 0 storage writes throughout ViewOnly lifecycle!
    let closed = close_view_only_document_inner(&state, &viewer, &vo_req).unwrap();
    assert!(closed.zero_filesystem_writes);
    assert!(closed.zero_storage_sync_events);
    assert_eq!(spy.put_count(), 0);
    assert_eq!(spy.delete_count(), 0);
}

#[tokio::test]
async fn wiki_works_agnostically_on_in_memory_storage_backend_and_enforces_expiry() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let owner_cfg = tempfile::tempdir().unwrap();
    let owner_pass = "mem-store-pass-98";
    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            "mem_owner@veil.test",
            "MemOwnerPassword!98",
            "dev_mem_owner",
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Cloud Agnostic Wiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;

    // Seed an initial encrypted root landing page so the encrypted WorkspaceManifest blob exists,
    // then mirror all opaque blobs into `InMemoryBlobStore` to prove storage-backend agnosticism!
    let _seed_root = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "MemReadme.md",
            "/Readme.md",
            Some("text/markdown"),
            b"# Cloud Agnostic Wiki\n",
        )
        .await;

    let nc = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
        harness.sync_root.path().to_path_buf(),
    ))
    .unwrap();
    let mem_store = Arc::new(InMemoryBlobStore::new());
    let storage_ws = WorkspaceId::new(&ws_id).unwrap();
    nc.mount_workspace(&storage_ws).await.unwrap();
    mem_store.mount_workspace(&storage_ws).await.unwrap();
    for blob_meta in nc.list_blobs(&storage_ws).await.unwrap() {
        let addr = BlobAddress::new(storage_ws.clone(), blob_meta.id);
        let (bytes, _) = nc
            .get_blob(&addr)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        let _ = mem_store
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(bytes),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();
    }

    let (state, editor, editor_io, _viewer) =
        harness.build_desktop_stack(owner_cfg.path(), Arc::clone(&mem_store));
    let session_id = harness
        .login_desktop(
            &state,
            "mem_owner@veil.test",
            "MemOwnerPassword!98",
            &owner_totp,
        )
        .await;

    let page = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Design.md".to_owned(),
            initial_content: SecretText::new("# Design\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_mem_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let sub = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Design.md".to_owned(),
            subpage_title: "RFC-01".to_owned(),
            initial_content: SecretText::new("# RFC-01\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_mem_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(sub.promoted_to.as_deref(), Some("/Design/Readme.md"));
    assert_eq!(sub.virtual_path, "/Design/RFC-01.md");

    // Open & close cleanly
    let opened = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: page.resource_id.clone(),
                device_id: Some("dev_mem_owner".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(opened.document.virtual_path, "/Design/Readme.md");

    let _ = editor_io
        .close_document(
            &state,
            &editor,
            EditorIoCloseRequest {
                document_session_id: opened.document.document_session_id,
                close_document_session: true,
            },
        )
        .unwrap();

    // Advance clock past access token expiry (3600s) -> must fail closed with SessionLocked!
    harness.clock.advance_secs(4000);
    let expired_err = wiki_create_page_inner(
        &state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/AfterExpiry.md".to_owned(),
            initial_content: SecretText::new("# Expired\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_mem_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await;
    assert!(matches!(expired_err, Err(DesktopError::SessionLocked(_))));
}

#[tokio::test]
async fn wiki_ipc_rejects_double_slash_parent_and_spoofed_view_only_mime_or_magic() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let owner_cfg = TempDir::new().unwrap();
    let owner_pass = "OwnerPass#98Hardening";

    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            "hardening_owner@veil.test",
            "HardeningPass!98",
            "dev_hardening_owner",
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Hardening Wiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;

    // 1. Spoofed MIME hint (`text/html`) on a `.md` file
    let spoof_html_res = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "SpoofHtml.md",
            "/SpoofHtml.md",
            Some("text/html"),
            b"# Looks like markdown\n",
        )
        .await;

    // 2. Spoofed `%PDF-1.4` binary header on a `.md` file with `text/markdown` MIME
    let spoof_pdf_res = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "SpoofPdf.md",
            "/SpoofPdf.md",
            Some("text/markdown"),
            b"%PDF-1.4\n1 0 obj <<>> endobj\n%%EOF\n",
        )
        .await;

    // 3. Valid `.md` page for atomic expected_session_id check on Editable path
    let valid_res = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "Valid.md",
            "/Valid.md",
            Some("text/markdown"),
            b"# Valid\n",
        )
        .await;

    let nc = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let (state, editor, editor_io, _viewer) = harness.build_desktop_stack(owner_cfg.path(), nc);
    let session_id = harness
        .login_desktop(
            &state,
            "hardening_owner@veil.test",
            "HardeningPass!98",
            &owner_totp,
        )
        .await;

    // A. `wiki_create_subpage_inner` with `"//"`, `"///"`, `"  //  "` must return InvalidInput, NEVER panic!
    for bad_parent in ["//", "///", "  //  "] {
        let err = wiki_create_subpage_inner(
            &state,
            CreateWikiSubpageRequest {
                workspace_id: ws_id.clone(),
                parent_virtual_path: bad_parent.to_owned(),
                subpage_title: "Sub".to_owned(),
                initial_content: SecretText::new("# Sub\n".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                device_id: Some("dev_hardening_owner".to_owned()),
                expected_session_id: Some(session_id),
                cipher_suite: None,
                restricted: false,
                additional_recipient_users: Vec::new(),
            },
        )
        .await;
        assert!(
            matches!(err, Err(DesktopError::InvalidInput(_))),
            "expected `{bad_parent}` to fail with InvalidInput, got {err:?}"
        );
    }

    // B. ViewOnly fallback in `wiki_parse_active_document_inner` MUST reject spoofed `text/html` MIME
    //    and `%PDF-1.4` magic header even after watermark verification succeeds.
    for res_id in [spoof_html_res, spoof_pdf_res.clone()] {
        let opened_doc = state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some("dev_hardening_owner".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                read_only: false,
                skip_edit_lease: false,
            })
            .await
            .unwrap();
        let _wm = state
            .watermark_state()
            .build_document_watermark_spec(
                &state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: opened_doc.document_session_id,
                    force_refresh: true,
                },
            )
            .await
            .unwrap();
        let parse_res = wiki_parse_active_document_inner(
            &state,
            &editor,
            &ParseActiveWikiDocumentRequest {
                document_session_id: opened_doc.document_session_id,
                expected_session_id: Some(session_id),
            },
        );
        assert!(
            matches!(parse_res, Err(DesktopError::InvalidInput(_))),
            "expected spoofed ViewOnly markdown parse to fail with InvalidInput, got {parse_res:?}"
        );
        let _ = state.close_document_session(opened_doc.document_session_id);
    }

    // B2. Editable `.md` pipeline MUST ALSO fail closed on `%PDF-1.4` binary magic header disguised as `.md`.
    let spoof_pdf_edit_err = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: spoof_pdf_res,
                device_id: Some("dev_hardening_owner".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await;
    assert!(
        matches!(spoof_pdf_edit_err, Err(DesktopError::InvalidInput(_))),
        "expected spoofed %PDF-1.4 Editable markdown open to fail closed with InvalidInput, got {spoof_pdf_edit_err:?}"
    );

    // C. Editable path in `wiki_parse_active_document_inner` atomically rejects mismatched expected_session_id.
    let opened_edit = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: valid_res,
                device_id: Some("dev_hardening_owner".to_owned()),
                passphrase: Some(SecretText::new(owner_pass.to_owned())),
                expected_session_id: Some(session_id),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let wrong_sid = uuid::Uuid::new_v4();
    let mismatch_err = wiki_parse_active_document_inner(
        &state,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: opened_edit.document.document_session_id,
            expected_session_id: Some(wrong_sid),
        },
    );
    assert!(
        matches!(mismatch_err, Err(DesktopError::SessionLocked(_))),
        "expected mismatched expected_session_id to fail closed with SessionLocked, got {mismatch_err:?}"
    );
    let ok_parsed = wiki_parse_active_document_inner(
        &state,
        &editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: opened_edit.document.document_session_id,
            expected_session_id: Some(session_id),
        },
    )
    .expect("matching session_id parses editable markdown");
    assert_eq!(ok_parsed.display_title, "Valid");
}

#[tokio::test]
async fn wiki_subpage_and_breadcrumbs_promote_demoted_index_alongside_readme() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let owner_cfg = TempDir::new().unwrap();
    let owner_pass = "OwnerPass#98Prec";

    let (owner_uid, owner_totp) = harness
        .provision_user(
            owner_cfg.path(),
            "prec_owner@veil.test",
            "PrecedencePass!98",
            "dev_prec_owner",
            owner_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(owner_cfg.path(), &owner_totp, "Precedence Wiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &owner_uid, "owner")
        .await;

    let res_root_readme = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "Readme.md",
            "/Readme.md",
            Some("text/markdown"),
            b"# Root Landing\n",
        )
        .await;
    let res_root_index = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "index.md",
            "/index.md",
            Some("text/markdown"),
            b"# Demoted Root Index\n",
        )
        .await;
    let res_prec_readme = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "Readme.md",
            "/Precedence/Readme.md",
            Some("text/markdown"),
            b"# Precedence Landing\n",
        )
        .await;
    let res_prec_index = harness
        .encrypt_fixture(
            owner_cfg.path(),
            &owner_totp,
            owner_pass,
            &ws_id,
            "index.md",
            "/Precedence/index.md",
            Some("text/markdown"),
            b"# Demoted Folder Index\n",
        )
        .await;

    let nc = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let (state, _editor, _editor_io, _viewer) = harness.build_desktop_stack(owner_cfg.path(), nc);
    let session_id = harness
        .login_desktop(
            &state,
            "prec_owner@veil.test",
            "PrecedencePass!98",
            &owner_totp,
        )
        .await;

    let listing = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_prec_owner".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
        })
        .await
        .unwrap();
    let sync_mgr = WorkspaceSyncManager::new();
    let tree = build_workspace_tree(&listing, sync_mgr.snapshot(), 0);
    let wiki_tree = tree.wiki_tree.as_ref().expect("wiki_tree built");

    // 1. Breadcrumbs for demoted `/Precedence/index.md` must NOT cross-wire `res_prec_readme`.
    let prec_index_crumbs = compute_wiki_breadcrumbs(wiki_tree, "/Precedence/index.md");
    assert_eq!(prec_index_crumbs.len(), 3);
    assert_eq!(prec_index_crumbs[0].label, "Precedence Wiki");
    assert_eq!(
        prec_index_crumbs[0].resource_id.as_deref(),
        Some(res_root_readme.as_str())
    );
    assert!(!prec_index_crumbs[0].is_current);
    assert_eq!(prec_index_crumbs[1].label, "Precedence");
    assert_eq!(
        prec_index_crumbs[1].virtual_path.as_deref(),
        Some("/Precedence/Readme.md")
    );
    assert_eq!(
        prec_index_crumbs[1].resource_id.as_deref(),
        Some(res_prec_readme.as_str())
    );
    assert!(!prec_index_crumbs[1].is_current);
    assert_eq!(prec_index_crumbs[2].label, "index");
    assert_eq!(
        prec_index_crumbs[2].virtual_path.as_deref(),
        Some("/Precedence/index.md")
    );
    assert_eq!(
        prec_index_crumbs[2].resource_id.as_deref(),
        Some(res_prec_index.as_str())
    );
    assert!(prec_index_crumbs[2].is_current);

    // 2. Breadcrumbs for demoted root `/index.md` must emit `[Root (false), index (true)]`.
    let root_index_crumbs = compute_wiki_breadcrumbs(wiki_tree, "/index.md");
    assert_eq!(root_index_crumbs.len(), 2);
    assert_eq!(
        root_index_crumbs[0].resource_id.as_deref(),
        Some(res_root_readme.as_str())
    );
    assert!(!root_index_crumbs[0].is_current);
    assert_eq!(root_index_crumbs[1].label, "index");
    assert_eq!(
        root_index_crumbs[1].virtual_path.as_deref(),
        Some("/index.md")
    );
    assert_eq!(
        root_index_crumbs[1].resource_id.as_deref(),
        Some(res_root_index.as_str())
    );
    assert!(root_index_crumbs[1].is_current);

    // 3. `+ New Subpage` under demoted `/Precedence/index.md` MUST promote leaf to
    //    `/Precedence/index/Readme.md` + `/Precedence/index/Child Note.md` (matching TS parity!).
    let promoted_folder_index = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Precedence/index.md".to_owned(),
            subpage_title: "Child Note".to_owned(),
            initial_content: SecretText::new("# Child Note\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_prec_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect("demoted folder index.md leaf promotion succeeds");
    assert_eq!(
        promoted_folder_index.promoted_from.as_deref(),
        Some("/Precedence/index.md")
    );
    assert_eq!(
        promoted_folder_index.promoted_to.as_deref(),
        Some("/Precedence/index/Readme.md")
    );
    assert_eq!(
        promoted_folder_index.promoted_resource_id.as_deref(),
        Some(res_prec_index.as_str())
    );
    assert_eq!(
        promoted_folder_index.virtual_path,
        "/Precedence/index/Child Note.md"
    );

    // 4. `+ New Subpage` under winning `/Precedence/Readme.md` still creates directly in folder.
    let direct_sibling = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Precedence/Readme.md".to_owned(),
            subpage_title: "Direct Sibling".to_owned(),
            initial_content: SecretText::new("# Direct Sibling\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_prec_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect("winning Readme.md direct subpage succeeds");
    assert_eq!(direct_sibling.promoted_from, None);
    assert_eq!(direct_sibling.promoted_to, None);
    assert_eq!(direct_sibling.virtual_path, "/Precedence/Direct Sibling.md");

    // 5. `+ New Subpage` under demoted root `/index.md` promotes to `/index/Readme.md` + `/index/Root Child.md`.
    let promoted_root_index = wiki_create_subpage_inner(
        &state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/index.md".to_owned(),
            subpage_title: "Root Child".to_owned(),
            initial_content: SecretText::new("# Root Child\n".to_owned()),
            passphrase: Some(SecretText::new(owner_pass.to_owned())),
            device_id: Some("dev_prec_owner".to_owned()),
            expected_session_id: Some(session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect("demoted root index.md leaf promotion succeeds");
    assert_eq!(
        promoted_root_index.promoted_from.as_deref(),
        Some("/index.md")
    );
    assert_eq!(
        promoted_root_index.promoted_to.as_deref(),
        Some("/index/Readme.md")
    );
    assert_eq!(
        promoted_root_index.promoted_resource_id.as_deref(),
        Some(res_root_index.as_str())
    );
    assert_eq!(promoted_root_index.virtual_path, "/index/Root Child.md");
}

#[tokio::test]
async fn wiki_leaf_promotion_does_not_resurrect_revoked_parent_collaborator() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("promo_revoke_alice_cfg");
    let bob_cfg = harness.work_dir.path().join("promo_revoke_bob_cfg");
    let charlie_cfg = harness.work_dir.path().join("promo_revoke_charlie_cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();
    fs::create_dir_all(&charlie_cfg).unwrap();

    let alice_pass = "AlicePromoRevoke!11";
    let bob_pass = "BobPromoRevoke!22";
    let charlie_pass = "CharliePromoRevoke!33";

    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-promo-revoke@veil.test",
            "AlicePromoAcct!11",
            "dev_promo_alice",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-promo-revoke@veil.test",
            "BobPromoAcct!22",
            "dev_promo_bob",
            bob_pass,
        )
        .await;
    let (charlie_id, charlie_totp) = harness
        .provision_user(
            &charlie_cfg,
            "charlie-promo-revoke@veil.test",
            "CharliePromoAcct!33",
            "dev_promo_charlie",
            charlie_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(&alice_cfg, &alice_totp, "PromoRevokeWiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "editor")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &charlie_id, "viewer")
        .await;

    let parent_res_id = harness
        .encrypt_restricted_fixture(
            &alice_cfg,
            &alice_totp,
            alice_pass,
            &ws_id,
            "guide.md",
            "/Guides/Guide.md",
            Some("text/markdown"),
            b"# Shared Guide\nOriginal leaf page content.\n",
        )
        .await;

    // Share manifest and parent leaf page with both Bob and Charlie so stale
    // `WorkspaceManifest` `shares:<parent_res_id>` records both collaborators.
    for target_user in [&bob_id, &charlie_id] {
        for resource_id in ["res_workspace_manifest", parent_res_id.as_str()] {
            harness.advance_totp_window();
            let sc = harness.generate_totp_code(&alice_totp);
            let mut input = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc]);
            let _ = harness
                .run_cli(
                    &alice_cfg,
                    &[
                        "share",
                        "--workspace-id",
                        &ws_id,
                        "--resource-id",
                        resource_id,
                        "--recipient-user",
                        target_user,
                        "--passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut input,
                )
                .await;
        }
    }

    // Revoke Charlie strictly on `/Guides/Guide.md` on the server (Charlie remains
    // in the workspace with access to other resources, and stale manifest `shares:` still lists Charlie).
    let alice_cli_session = SessionStore::new(alice_cfg.clone())
        .load_required()
        .unwrap();
    harness.advance_totp_window();
    let revoke_totp = harness.generate_totp_code(&alice_totp);
    let step_up: Value = harness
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
    let alice_step_up = step_up["step_up_token"].as_str().unwrap();

    let revoke_path = format!("/v1/workspaces/{ws_id}/resources/{parent_res_id}/revoke");
    let revoke_payload = serde_json::to_vec(&json!({
        "recipient_user_id": charlie_id,
        "device_id": "dev_promo_alice"
    }))
    .unwrap();
    let alice_store = SessionStore::new(alice_cfg.clone());
    let alice_dev_id = veil_core::DeviceId::new("dev_promo_alice").unwrap();
    let alice_keystore =
        veil_cli::EncryptedDeviceKeystore::load(&alice_store.device_keystore_path(&alice_dev_id))
            .unwrap();
    let alice_reg = veil_crypto::PurgeRegistry::new();
    let alice_keypair = alice_keystore
        .unlock(&SecretText::new(alice_pass), &alice_reg)
        .unwrap();
    let dpop_ts = harness.clock.now().timestamp();
    let dpop_nonce = [0x42u8; veil_core::dpop::DPOP_NONCE_LEN];
    let dpop_nonce_b64 = veil_core::dpop::encode_b64url_nopad(&dpop_nonce);
    let dpop_transcript = veil_core::dpop::build_http_dpop_transcript(
        "POST",
        &revoke_path,
        "dev_promo_alice",
        &dpop_ts.to_string(),
        &dpop_nonce_b64,
        alice_cli_session.access_token.expose_secret().as_bytes(),
        alice_step_up.as_bytes(),
        &revoke_payload,
    );
    let dpop_sig = alice_keypair.sign_ed25519(&dpop_transcript).unwrap();
    let dpop_header =
        veil_core::dpop::format_dpop_proof_header(dpop_ts, &dpop_nonce, &dpop_sig).unwrap();

    let revoke_resp = harness
        .http
        .post(harness.url(&revoke_path))
        .bearer_auth(alice_cli_session.access_token.expose_secret())
        .header(STEP_UP_HEADER, alice_step_up)
        .header(veil_cli::DEVICE_ID_HEADER, "dev_promo_alice")
        .header(veil_cli::DPOP_HEADER, dpop_header)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(revoke_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let revoke_body: Value = revoke_resp.json().await.unwrap();
    assert_eq!(revoke_body["revoked_envelopes"], 1);

    let backend = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let (alice_state, _, _, _) = harness.build_desktop_stack(&alice_cfg, Arc::clone(&backend));
    let (bob_state, _, _, _) = harness.build_desktop_stack(&bob_cfg, Arc::clone(&backend));
    let (charlie_state, _, _, _) = harness.build_desktop_stack(&charlie_cfg, Arc::clone(&backend));

    let alice_session_id = harness
        .login_desktop(
            &alice_state,
            "alice-promo-revoke@veil.test",
            "AlicePromoAcct!11",
            &alice_totp,
        )
        .await;
    let _bob_session_id = harness
        .login_desktop(
            &bob_state,
            "bob-promo-revoke@veil.test",
            "BobPromoAcct!22",
            &bob_totp,
        )
        .await;
    let _charlie_session_id = harness
        .login_desktop(
            &charlie_state,
            "charlie-promo-revoke@veil.test",
            "CharliePromoAcct!33",
            &charlie_totp,
        )
        .await;

    // Alice promotes `/Guides/Guide.md` -> `/Guides/Guide/Readme.md` + `/Guides/Guide/Secret Subpage.md`.
    let promoted = wiki_create_subpage_inner(
        &alice_state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Guides/Guide.md".to_owned(),
            subpage_title: "Secret Subpage".to_owned(),
            initial_content: SecretText::new(
                "# Secret Subpage\nRestricted to active recipients.\n".to_owned(),
            ),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            device_id: Some("dev_promo_alice".to_owned()),
            expected_session_id: Some(alice_session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect("owner leaf promotion succeeds");
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Guides/Guide.md"));
    assert_eq!(
        promoted.promoted_to.as_deref(),
        Some("/Guides/Guide/Readme.md")
    );
    assert_eq!(promoted.virtual_path, "/Guides/Guide/Secret Subpage.md");

    // Active parent collaborator Bob MUST receive the promoted subpage's DEK and be able to open it.
    let bob_opened = bob_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: promoted.resource_id.clone(),
            passphrase: Some(SecretText::new(bob_pass.to_owned())),
            device_id: Some("dev_promo_bob".to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("active collaborator Bob must be able to open promoted subpage");
    assert_eq!(bob_opened.virtual_path, "/Guides/Guide/Secret Subpage.md");

    // Revoked parent collaborator Charlie MUST NOT receive the promoted subpage's DEK!
    let charlie_err = charlie_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: promoted.resource_id.clone(),
            passphrase: Some(SecretText::new(charlie_pass.to_owned())),
            device_id: Some("dev_promo_charlie".to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect_err("revoked collaborator Charlie MUST NOT be resurrected on promoted subpage");
    assert!(
        matches!(
            charlie_err,
            DesktopError::Server { .. }
                | DesktopError::CapabilityDenied(_)
                | DesktopError::SecurityPolicyViolation(_)
                | DesktopError::Config(_)
        ),
        "expected access denial for revoked collaborator Charlie, got: {charlie_err:?}"
    );
}

#[tokio::test]
async fn wiki_leaf_promotion_succeeds_for_non_admin_editor_on_shared_page() {
    let harness = WikiTestHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_cfg = harness.work_dir.path().join("promo_editor_alice_cfg");
    let bob_cfg = harness.work_dir.path().join("promo_editor_bob_cfg");
    fs::create_dir_all(&alice_cfg).unwrap();
    fs::create_dir_all(&bob_cfg).unwrap();

    let alice_pass = "AliceEditorPromo!11";
    let bob_pass = "BobEditorPromo!22";

    let (alice_id, alice_totp) = harness
        .provision_user(
            &alice_cfg,
            "alice-editor-promo@veil.test",
            "AliceEdAcct!11",
            "dev_edpromo_alice",
            alice_pass,
        )
        .await;
    let (bob_id, bob_totp) = harness
        .provision_user(
            &bob_cfg,
            "bob-editor-promo@veil.test",
            "BobEdAcct!22",
            "dev_edpromo_bob",
            bob_pass,
        )
        .await;

    let ws_id = harness
        .create_workspace(&alice_cfg, &alice_totp, "EditorPromoWiki")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &alice_id, "owner")
        .await;
    harness
        .assign_role(&mut admin, &ws_id, &bob_id, "editor")
        .await;

    let parent_res_id = harness
        .encrypt_fixture(
            &alice_cfg,
            &alice_totp,
            alice_pass,
            &ws_id,
            "playbook.md",
            "/Playbook.md",
            Some("text/markdown"),
            b"# Playbook\nShared leaf page editable by Bob.\n",
        )
        .await;

    // Alice onboards non-Admin Editor Bob with a single O(1) WKEK wrap (no per-file share needed!).
    harness.advance_totp_window();
    let sc = harness.generate_totp_code(&alice_totp);
    let mut input = ScriptedSecretInput::from_stdin_lines([alice_pass.to_owned(), sc]);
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
            &mut input,
        )
        .await;

    let backend = Arc::new(
        NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            harness.sync_root.path().to_path_buf(),
        ))
        .unwrap(),
    );
    let (alice_state, _, _, _) = harness.build_desktop_stack(&alice_cfg, Arc::clone(&backend));
    let (bob_state, _, _, _) = harness.build_desktop_stack(&bob_cfg, Arc::clone(&backend));

    let _alice_session_id = harness
        .login_desktop(
            &alice_state,
            "alice-editor-promo@veil.test",
            "AliceEdAcct!11",
            &alice_totp,
        )
        .await;
    let bob_session_id = harness
        .login_desktop(
            &bob_state,
            "bob-editor-promo@veil.test",
            "BobEdAcct!22",
            &bob_totp,
        )
        .await;

    // Non-Admin Editor Bob promotes shared leaf `/Playbook.md` -> `/Playbook/Readme.md` + `/Playbook/Checklist.md`.
    let promoted = wiki_create_subpage_inner(
        &bob_state,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Playbook.md".to_owned(),
            subpage_title: "Checklist".to_owned(),
            initial_content: SecretText::new("# Checklist\n- Step 1\n".to_owned()),
            passphrase: Some(SecretText::new(bob_pass.to_owned())),
            device_id: Some("dev_edpromo_bob".to_owned()),
            expected_session_id: Some(bob_session_id),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .expect("non-Admin Editor Bob must be able to promote a shared leaf page without 403");
    assert_eq!(promoted.promoted_from.as_deref(), Some("/Playbook.md"));
    assert_eq!(promoted.promoted_to.as_deref(), Some("/Playbook/Readme.md"));
    assert_eq!(
        promoted.promoted_resource_id.as_deref(),
        Some(parent_res_id.as_str())
    );
    assert_eq!(promoted.virtual_path, "/Playbook/Checklist.md");

    // Both Alice (Owner) and Bob (Editor) can open the promoted parent `/Playbook/Readme.md`,
    // and Bob can open the newly created `/Playbook/Checklist.md`.
    let alice_parent = alice_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: parent_res_id.clone(),
            passphrase: Some(SecretText::new(alice_pass.to_owned())),
            device_id: Some("dev_edpromo_alice".to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("Owner Alice retains access to promoted parent Readme.md");
    assert_eq!(alice_parent.virtual_path, "/Playbook/Readme.md");
    assert_eq!(alice_parent.original_filename, "Readme.md");

    let bob_subpage = bob_state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: promoted.resource_id.clone(),
            passphrase: Some(SecretText::new(bob_pass.to_owned())),
            device_id: Some("dev_edpromo_bob".to_owned()),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("Editor Bob can open newly created subpage");
    assert_eq!(bob_subpage.virtual_path, "/Playbook/Checklist.md");
}
