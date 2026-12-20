//! End-to-end integration tests for Story #34 (Authenticated Workspace Browser UI,
//! Rust-Decrypted Virtual Folder/File Tree with Effective Permissions, Live
//! `StorageBackend::watch_sync_state` Sync Indicators, and Immediate Purge on
//! Workspace Switch / Lock / Logout / Window Close / App Exit).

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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use std::pin::Pin;
use std::task::{Context, Poll};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io_and_clock,
};
use veil_crypto::KdfParams;
use veil_desktop::{
    BrowseWorkspaceRequest, ChannelSyncEventSink, DesktopAppState, DesktopError,
    DesktopRuntimeConfig, EffectivePermission, LoginRequest, OpenDocumentSessionRequest,
    PermissionReason, SessionLifecycleStatus, SwitchWorkspaceRequest, SyncStatusKind,
    VerifyTotpRequest, WorkspaceSyncEventSink, WorkspaceSyncManager, WorkspaceTreeNodeDto,
};

use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};
use veil_storage::{
    AsyncSyncEventStream, BlobAddress, BlobId, BlobMetadata, BlobObject, BlobStream, BoxFuture,
    ConflictDetail, InMemoryBlobStore, NEXTCLOUD_VEIL_ROOT_DIR, StorageBackend, StorageError,
    SyncEvent, SyncEventStream, SyncState, VersionToken, WorkspaceId as StorageWorkspaceId,
    WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "veil-ws-browser-it-bootstrap-secret-2026";
const DOC_SENTINEL: &[u8] = b"CONFIDENTIAL_WORKSPACE_BROWSER_PLAINTEXT_SENTINEL_DO_NOT_LEAK";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

#[derive(Default)]
struct PathGateInner {
    paused_path: Option<String>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Clone, Default)]
struct PathGate {
    inner: Arc<Mutex<PathGateInner>>,
}

impl PathGate {
    fn arm(&self, path: &str) -> (Arc<Notify>, Arc<Notify>) {
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut guard = self.inner.lock().unwrap();
        guard.paused_path = Some(path.to_owned());
        guard.arrived = Arc::clone(&arrived);
        guard.release = Arc::clone(&release);
        (arrived, release)
    }

    async fn maybe_pause(&self, path: &str) {
        let handles = {
            let mut guard = self.inner.lock().unwrap();
            if guard.paused_path.as_deref() == Some(path) {
                guard.paused_path = None;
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

struct BrowserTestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    gate: PathGate,
    passphrases: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl BrowserTestHarness {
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

        let gate = PathGate::default();
        let gate_for_mw = gate.clone();
        let router =
            build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
                let gate = gate_for_mw.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    let resp: Response = next.run(req).await;
                    gate.maybe_pause(&path).await;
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

        Self {
            server_url: format!("http://{addr}"),
            clock,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            gate,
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
            "ws-browser-it".to_owned(),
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

    async fn create_workspace_with_role(
        &self,
        cli_cfg: &Path,
        totp_secret: &str,
        admin: &mut AdminActor,
        user_id: &str,
        name: &str,
        role: &str,
    ) -> String {
        let passphrase = self
            .passphrases
            .lock()
            .unwrap()
            .get(cli_cfg)
            .cloned()
            .expect("provisioned passphrase for cli_cfg");
        self.advance_totp_window();
        let ws_code = self.generate_totp_code(totp_secret);
        let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, passphrase.clone()]);
        let ws_out = self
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
                &mut ws_in,
            )
            .await;
        let workspace_id = ws_out["workspace_id"].as_str().unwrap().to_owned();
        self.assign_role(admin, &workspace_id, user_id, "owner")
            .await;
        self.advance_totp_window();
        let mount_code = self.generate_totp_code(totp_secret);
        let mut mount_in = ScriptedSecretInput::from_stdin_lines([mount_code, passphrase]);
        let _ = self
            .run_cli(
                cli_cfg,
                &[
                    "workspace",
                    "mount",
                    "--workspace-id",
                    &workspace_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut mount_in,
            )
            .await;
        if role != "owner" {
            self.assign_role(admin, &workspace_id, user_id, role).await;
        }
        workspace_id
    }

    async fn encrypt_doc(
        &self,
        cli_cfg: &Path,
        workspace_id: &str,
        virtual_path: &str,
        content: &[u8],
        passphrase: &str,
        totp_secret: &str,
    ) -> (String, String) {
        let local_name = format!(
            "upload_{}_{}",
            uuid::Uuid::new_v4(),
            virtual_path.rsplit('/').next().unwrap_or("doc.bin")
        );
        let file_path = self.work_dir.path().join(local_name);
        fs::write(&file_path, content).unwrap();

        self.advance_totp_window();
        let code = self.generate_totp_code(totp_secret);
        let mut enc_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), code]);
        let out = self
            .run_cli(
                cli_cfg,
                &[
                    "encrypt",
                    "--workspace-id",
                    workspace_id,
                    "--input",
                    &file_path.display().to_string(),
                    "--virtual-path",
                    virtual_path,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enc_in,
            )
            .await;
        (
            out["resource_id"].as_str().unwrap().to_owned(),
            out["opaque_blob_id"].as_str().unwrap().to_owned(),
        )
    }

    fn copy_sync_blobs_into_memory_store(&self, workspace_id: &str, store: &InMemoryBlobStore) {
        let storage_ws = StorageWorkspaceId::new(workspace_id).unwrap();
        store.mount_workspace_sync(storage_ws.clone());
        let ws_dir = self
            .sync_root
            .path()
            .join(NEXTCLOUD_VEIL_ROOT_DIR)
            .join(workspace_id);
        for entry in fs::read_dir(ws_dir).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() {
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            if let Ok(blob_id) = BlobId::new(name) {
                let bytes = fs::read(&path).unwrap();
                let addr = BlobAddress::new(storage_ws.clone(), blob_id);
                let _ = store.simulate_remote_put(&addr, bytes);
            }
        }
    }

    fn desktop_state(&self, config_dir: &Path) -> Arc<DesktopAppState> {
        Arc::new(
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
            .unwrap(),
        )
    }
}

fn assert_no_secrets_serialized<T: Serialize>(label: &str, payload: &T, forbidden: &[&str]) {
    let json = serde_json::to_string(payload).unwrap();
    for secret in forbidden {
        assert!(
            !secret.is_empty() && !json.contains(secret),
            "serialized `{label}` leaked forbidden secret value!"
        );
    }
}

#[tokio::test]
async fn workspace_browser_mfa_tree_permissions_and_live_sync_lifecycle() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cli_cfg = h.work_dir.path().join("alice-cli");
    let alice_email = "alice@veil.test";
    let alice_password = "AliceBrowserPassword!2026";
    let alice_passphrase = "AliceBrowserKeystore!9876";
    let alice_device = "dev_alice_browser_01";

    let (alice_user_id, alice_totp_secret) = h
        .provision_user(
            &alice_cli_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    let ws_edit = h
        .create_workspace_with_role(
            &alice_cli_cfg,
            &alice_totp_secret,
            &mut admin,
            &alice_user_id,
            "Executive Vault",
            "editor",
        )
        .await;

    // Upload files across nested folders covering both editable & view-only HLR §6 formats.
    let (_res_xlsx, blob_xlsx) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_edit,
            "/Finance/Q4/Budget.xlsx",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;
    let (_res_pdf, _blob_pdf) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_edit,
            "/Finance/Q4/Board_Summary.pdf",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;
    let (_res_png, _blob_png) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_edit,
            "/Design/Diagram.png",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;
    let (_res_txt, _blob_txt) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_edit,
            "/Notes.txt",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;

    // Build clean desktop config with keystore + opaque workspace mount metadata (NO session.json).
    let desktop_cfg = h.work_dir.path().join("alice-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::create_dir_all(desktop_cfg.join("workspaces")).unwrap();
    fs::copy(
        alice_cli_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
    )
    .unwrap();
    fs::copy(
        alice_cli_cfg
            .join("workspaces")
            .join(format!("{ws_edit}.json")),
        desktop_cfg
            .join("workspaces")
            .join(format!("{ws_edit}.json")),
    )
    .unwrap();

    // Populate a pluggable InMemoryBlobStore to verify pluggable StorageBackend support
    // AND deterministic live `watch_sync_state` streaming.
    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_edit, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));

    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    // 1. Unauthenticated requests must fail closed.
    assert!(matches!(
        sync_manager.discover_workspaces(&desktop).await,
        Err(DesktopError::NotAuthenticated(_))
    ));
    assert!(matches!(
        sync_manager
            .browse_workspace_tree(
                &desktop,
                BrowseWorkspaceRequest {
                    workspace_id: ws_edit.clone(),
                    device_id: None,
                    passphrase: Some(SecretText::new(alice_passphrase)),
                },
                Arc::clone(&sink_dyn),
            )
            .await,
        Err(DesktopError::NotAuthenticated(_))
    ));

    // 2. Password login without TOTP enters PendingTotp; workspace browser remains blocked!
    let pending = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: None,
        })
        .await
        .unwrap();
    assert_eq!(pending.status, SessionLifecycleStatus::PendingTotp);
    assert!(!desktop_cfg.join("session.json").exists());

    assert!(matches!(
        sync_manager.discover_workspaces(&desktop).await,
        Err(DesktopError::TotpRequired(_))
    ));
    assert!(matches!(
        sync_manager
            .start_watch(&desktop, &ws_edit, Arc::clone(&sink_dyn))
            .await,
        Err(DesktopError::TotpRequired(_))
    ));

    // 3. Complete mandatory TOTP MFA challenge -> Authenticated.
    h.advance_totp_window();
    let totp_code = h.generate_totp_code(&alice_totp_secret);
    let authed = desktop
        .verify_totp(VerifyTotpRequest {
            code: SecretText::new(totp_code),
        })
        .await
        .unwrap();
    assert_eq!(authed.status, SessionLifecycleStatus::Authenticated);
    assert!(authed.totp_verified);

    // 4. Discover local opaque workspaces combining workspace_state + sync_root + storage_backend.
    let discovered = sync_manager.discover_workspaces(&desktop).await.unwrap();
    assert_eq!(discovered.workspaces.len(), 1);
    assert_eq!(discovered.workspaces[0].workspace_id, ws_edit);
    assert!(discovered.workspaces[0].source.contains("workspace_state"));
    assert!(discovered.workspaces[0].source.contains("storage_backend"));

    // 5. Browse workspace tree with Editable capability.
    let tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_edit.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(alice_passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();

    assert_no_secrets_serialized(
        "WorkspaceTreeDto",
        &tree,
        &[
            alice_password,
            alice_passphrase,
            std::str::from_utf8(DOC_SENTINEL).unwrap(),
        ],
    );
    assert_eq!(tree.display_name, "Executive Vault");
    assert_eq!(tree.access_mode, CapabilityAccessMode::Editable);
    assert_eq!(tree.total_files, 4);
    assert_eq!(tree.total_folders, 3); // Design, Finance, Finance/Q4
    assert_eq!(tree.editable_file_count, 2); // Budget.xlsx, Notes.txt
    assert_eq!(tree.view_only_file_count, 2); // Board_Summary.pdf, Diagram.png
    assert!(tree.sync_snapshot.watching);
    assert_eq!(tree.sync_snapshot.state, SyncStatusKind::Synced);

    // Verify deterministic folder-first sorting: Design, Finance, Notes.txt.
    assert_eq!(tree.nodes.len(), 3);
    assert!(matches!(
        &tree.nodes[0],
        WorkspaceTreeNodeDto::Folder { name, file_count: 1, .. } if name == "Design"
    ));
    assert!(matches!(
        &tree.nodes[1],
        WorkspaceTreeNodeDto::Folder { name, file_count: 2, .. } if name == "Finance"
    ));
    assert!(matches!(
        &tree.nodes[2],
        WorkspaceTreeNodeDto::File {
            name,
            effective_permission: EffectivePermission::Edit,
            permission_reason: PermissionReason::CapabilityEditable,
            ..
        } if name == "Notes.txt"
    ));

    // Verify per-entry effective permission classification.
    let by_path = |p: &str| tree.entries.iter().find(|e| e.virtual_path == p).unwrap();
    assert_eq!(
        by_path("/Finance/Q4/Budget.xlsx").effective_permission,
        EffectivePermission::Edit
    );
    assert_eq!(
        by_path("/Finance/Q4/Board_Summary.pdf").effective_permission,
        EffectivePermission::ViewOnly
    );
    assert_eq!(
        by_path("/Finance/Q4/Board_Summary.pdf").permission_reason,
        PermissionReason::FormatViewOnly
    );
    assert_eq!(
        by_path("/Design/Diagram.png").effective_permission,
        EffectivePermission::ViewOnly
    );
    assert_eq!(
        by_path("/Notes.txt").effective_permission,
        EffectivePermission::Edit
    );

    // 6. Drive live `StorageBackend::watch_sync_state` transitions across all states!
    let storage_ws = StorageWorkspaceId::new(&ws_edit).unwrap();
    let target_blob = BlobId::new(&blob_xlsx).unwrap();
    let target_addr = BlobAddress::new(storage_ws.clone(), target_blob.clone());

    mem_store.emit_sync_event(
        &storage_ws,
        Some(target_blob.clone()),
        SyncState::Syncing,
        Some(VersionToken::from_revision(2)),
    );
    let evt_syncing = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt_syncing.state, SyncStatusKind::Syncing);
    assert_eq!(evt_syncing.blob_id.as_deref(), Some(blob_xlsx.as_str()));

    let conflict_sibling = BlobId::new(format!("{blob_xlsx}_conflict-20261204")).unwrap();
    let conflict_detail = ConflictDetail::new(
        Some(VersionToken::from_revision(2)),
        Some(VersionToken::from_revision(3)),
    )
    .with_conflicting_blob_id(conflict_sibling.clone());
    mem_store.emit_conflict_event(&target_addr, conflict_detail);
    let evt_conflict = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt_conflict.state, SyncStatusKind::Conflict);
    let dto_conflict = evt_conflict.conflict.as_ref().unwrap();
    assert_eq!(dto_conflict.local_version.as_deref(), Some("v2"));
    assert_eq!(dto_conflict.remote_version.as_deref(), Some("v3"));
    assert_eq!(
        dto_conflict.conflicting_blob_id.as_deref(),
        Some(conflict_sibling.as_str())
    );
    assert_eq!(sync_manager.snapshot().state, SyncStatusKind::Conflict);
    assert!(
        sync_manager
            .snapshot()
            .active_conflicts
            .contains_key(&blob_xlsx)
    );

    // Offline transition
    mem_store.set_offline(true);
    let evt_offline = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt_offline.state, SyncStatusKind::Offline);
    assert_eq!(sync_manager.snapshot().state, SyncStatusKind::Offline);

    // Error transition
    mem_store.emit_sync_event(
        &storage_ws,
        None,
        SyncState::Error("quota exceeded".to_owned()),
        None,
    );
    let evt_error = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt_error.state, SyncStatusKind::Error);
    assert_eq!(evt_error.error_message.as_deref(), Some("quota exceeded"));

    // Recovery back to Synced clears the blob's active conflict!
    mem_store.set_offline(false);
    let _evt_ws_online = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    mem_store.emit_sync_event(
        &storage_ws,
        Some(target_blob.clone()),
        SyncState::Synced,
        Some(VersionToken::from_revision(4)),
    );
    let evt_synced = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt_synced.state, SyncStatusKind::Synced);
    let recovered_snap = sync_manager.snapshot();
    assert_eq!(recovered_snap.state, SyncStatusKind::Synced);
    assert!(recovered_snap.active_conflicts.is_empty());

    // 7. Downgrade Alice's role to `viewer` -> ViewOnly capability enforces View-Only across ALL files!
    h.assign_role(&mut admin, &ws_edit, &alice_user_id, "viewer")
        .await;
    let view_only_tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_edit.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(alice_passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(view_only_tree.access_mode, CapabilityAccessMode::ViewOnly);
    assert_eq!(view_only_tree.editable_file_count, 0);
    assert_eq!(view_only_tree.view_only_file_count, 4);
    for entry in &view_only_tree.entries {
        assert_eq!(entry.effective_permission, EffectivePermission::ViewOnly);
        assert_eq!(
            entry.permission_reason,
            PermissionReason::CapabilityViewOnly
        );
    }
}

#[tokio::test]
async fn workspace_switch_lock_logout_window_close_and_exit_purge_watchers_and_docs() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cli_cfg = h.work_dir.path().join("alice-switch-cli");
    let alice_email = "alice-switch@veil.test";
    let alice_password = "AliceSwitchPassword!2026";
    let alice_passphrase = "AliceSwitchKeystore!9876";
    let alice_device = "dev_alice_switch_01";

    let (alice_user_id, alice_totp_secret) = h
        .provision_user(
            &alice_cli_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;

    let ws_a = h
        .create_workspace_with_role(
            &alice_cli_cfg,
            &alice_totp_secret,
            &mut admin,
            &alice_user_id,
            "Workspace Alpha",
            "editor",
        )
        .await;
    let ws_b = h
        .create_workspace_with_role(
            &alice_cli_cfg,
            &alice_totp_secret,
            &mut admin,
            &alice_user_id,
            "Workspace Beta",
            "editor",
        )
        .await;

    let (res_a, _blob_a) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_a,
            "/Alpha/Secret.txt",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;
    let (_res_b, _blob_b) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_b,
            "/Beta/Memo.txt",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("alice-switch-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice_cli_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);
    h.copy_sync_blobs_into_memory_store(&ws_b, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));

    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    let login_and_mfa = || async {
        h.advance_totp_window();
        let code = h.generate_totp_code(&alice_totp_secret);
        let sess = desktop
            .login(LoginRequest {
                email: alice_email.to_owned(),
                password: SecretText::new(alice_password),
                totp_code: Some(SecretText::new(code)),
            })
            .await
            .unwrap();
        assert_eq!(sess.status, SessionLifecycleStatus::Authenticated);
    };

    login_and_mfa().await;

    // Browse Workspace A and open a decrypted document session in Workspace A.
    let _tree_a = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_a.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(alice_passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_a.as_str())
    );

    let _open_doc = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_a.clone(),
            resource_id: res_a.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 1);

    // 1. Switch to Workspace B via `browse_workspace_tree`:
    //    MUST immediately purge Workspace A's open doc session AND cancel Workspace A's watcher!
    let tree_b = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_b.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(alice_passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(tree_b.purged_previous_document_sessions, 1);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_b.as_str())
    );

    // Emitting a sync event on Workspace A MUST NOT reach the sink!
    let storage_ws_a = StorageWorkspaceId::new(&ws_a).unwrap();
    mem_store.emit_sync_event(&storage_ws_a, None, SyncState::Offline, None);
    assert!(
        timeout(Duration::from_millis(80), rx.recv()).await.is_err(),
        "stale Workspace A sync event leaked after switching to Workspace B!"
    );

    // 2. Explicit `switch_workspace` clears watcher & purges open docs.
    let _open_again = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_a.clone(),
            resource_id: res_a.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(alice_passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(desktop.open_document_session_count(), 1);
    let switch_res = sync_manager
        .switch_workspace(
            &desktop,
            SwitchWorkspaceRequest {
                target_workspace_id: None,
            },
        )
        .unwrap();
    assert!(switch_res.watcher_stopped);
    assert_eq!(switch_res.purged_document_sessions, 1);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert!(!sync_manager.is_watching());
    assert_eq!(sync_manager.snapshot().state, SyncStatusKind::Idle);

    // 3. `lock_session` purges active watcher & documents via PurgeRegistry hook.
    let _ = sync_manager
        .start_watch(&desktop, &ws_b, Arc::clone(&sink_dyn))
        .await
        .unwrap();
    assert!(sync_manager.is_watching());
    let _ = desktop.lock_session();
    assert!(!sync_manager.is_watching());
    assert_eq!(sync_manager.snapshot().state, SyncStatusKind::Idle);
    let storage_ws_b = StorageWorkspaceId::new(&ws_b).unwrap();
    mem_store.emit_sync_event(&storage_ws_b, None, SyncState::Syncing, None);
    assert!(
        timeout(Duration::from_millis(80), rx.recv()).await.is_err(),
        "sync event leaked after lock_session!"
    );

    // 4. `logout` purges active watcher via PurgeRegistry hook.
    login_and_mfa().await;
    let _ = sync_manager
        .start_watch(&desktop, &ws_b, Arc::clone(&sink_dyn))
        .await
        .unwrap();
    assert!(sync_manager.is_watching());
    let _ = desktop.logout().await.unwrap();
    assert!(!sync_manager.is_watching());
    mem_store.emit_sync_event(&storage_ws_b, None, SyncState::Syncing, None);
    assert!(timeout(Duration::from_millis(80), rx.recv()).await.is_err());

    // 5. `purge_all_for_window_close` purges active watcher via PurgeRegistry hook.
    login_and_mfa().await;
    let _ = sync_manager
        .start_watch(&desktop, &ws_b, Arc::clone(&sink_dyn))
        .await
        .unwrap();
    assert!(sync_manager.is_watching());
    let _ = desktop.purge_all_for_window_close();
    assert!(!sync_manager.is_watching());

    // 6. `purge_all_for_app_exit` purges active watcher via PurgeRegistry hook.
    login_and_mfa().await;
    let _ = sync_manager
        .start_watch(&desktop, &ws_b, Arc::clone(&sink_dyn))
        .await
        .unwrap();
    assert!(sync_manager.is_watching());
    let _ = desktop.purge_all_for_app_exit();
    assert!(!sync_manager.is_watching());
}

#[tokio::test]
async fn concurrent_lock_during_browse_workspace_tree_leaves_zero_orphan_watchers() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("race-cli");
    let email = "race@veil.test";
    let password = "RacePassword!2026";
    let passphrase = "RaceKeystorePassphrase!1234";
    let device = "dev_race_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_id = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Race Vault",
            "editor",
        )
        .await;
    let _ = h
        .encrypt_doc(
            &cli_cfg,
            &ws_id,
            "/Secret/Plan.docx",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("race-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_id, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    // Pause in-flight capability/key retrieval so we can deterministically trigger lock_session mid-flight.
    let (arrived, release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let browse_task = {
        let sync_manager = Arc::clone(&sync_manager);
        let desktop = Arc::clone(&desktop);
        let ws_id = ws_id.clone();
        let sink_for_task: Arc<dyn WorkspaceSyncEventSink> =
            Arc::clone(&sink) as Arc<dyn WorkspaceSyncEventSink>;
        tokio::spawn(async move {
            sync_manager
                .browse_workspace_tree(
                    &desktop,
                    BrowseWorkspaceRequest {
                        workspace_id: ws_id,
                        device_id: None,
                        passphrase: Some(SecretText::new(passphrase)),
                    },
                    sink_for_task,
                )
                .await
        })
    };

    arrived.notified().await;
    let _ = desktop.lock_session();
    release.notify_one();

    let res = browse_task.await.unwrap();
    assert!(
        matches!(res, Err(DesktopError::SessionLocked(_))),
        "expected SessionLocked error on concurrent lock during browse, got {res:?}"
    );
    assert!(!sync_manager.is_watching());
    assert_eq!(sync_manager.snapshot().state, SyncStatusKind::Idle);
    assert_eq!(
        Arc::strong_count(&sink),
        1,
        "orphan background task still holds a reference to sync event sink"
    );

    // Emit event on backend and verify zero orphan watcher forwards anything.
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    mem_store.emit_sync_event(&storage_ws, None, SyncState::Syncing, None);
    assert!(timeout(Duration::from_millis(80), rx.recv()).await.is_err());
}

#[tokio::test]
async fn nextcloud_backend_conflict_copies_surface_in_workspace_tree() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("nc-cli");
    let email = "nc@veil.test";
    let password = "NextcloudPassword!2026";
    let passphrase = "NextcloudKeystore!1234";
    let device = "dev_nc_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_id = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Nextcloud Vault",
            "editor",
        )
        .await;
    let (_res_id, blob_id) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_id,
            "/Contracts/NDA.docx",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    // Create a Nextcloud opaque conflict sibling file in `<sync_root>/Veil/<ws_id>/`.
    let conflict_filename = format!("{blob_id}_conflict-20261204-120000");
    let ws_dir = h
        .sync_root
        .path()
        .join(NEXTCLOUD_VEIL_ROOT_DIR)
        .join(&ws_id);
    fs::write(
        ws_dir.join(&conflict_filename),
        b"opaque-conflict-ciphertext",
    )
    .unwrap();

    let desktop_cfg = h.work_dir.path().join("nc-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    // Use default cached NextcloudSyncBackend (no custom backend override).
    let desktop = h.desktop_state(&desktop_cfg);
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, _rx) = ChannelSyncEventSink::channel();

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            sink,
        )
        .await
        .unwrap();

    assert_eq!(tree.conflict_file_count, 1);
    assert_eq!(tree.sync_snapshot.state, SyncStatusKind::Conflict);
    assert!(tree.sync_snapshot.watching);
    assert_eq!(
        tree.sync_snapshot
            .active_conflicts
            .get(&blob_id)
            .and_then(|c| c.conflicting_blob_id.as_deref()),
        Some(conflict_filename.as_str())
    );
    assert_eq!(tree.entries[0].sync_status, "conflict");
    assert_eq!(
        tree.entries[0].conflict_blobs,
        vec![conflict_filename.clone()]
    );

    // Verify manifest-detected conflict posture is also persisted inside WorkspaceSyncManager
    // so `get_workspace_sync_state()` matches `tree.sync_snapshot` immediately (Finding 9).
    let session_id = desktop.authenticated_session_id().unwrap();
    let manager_snap = sync_manager.snapshot_for_session(session_id);
    assert_eq!(manager_snap.state, SyncStatusKind::Conflict);
    assert!(manager_snap.watching);
    assert_eq!(manager_snap.workspace_id.as_deref(), Some(ws_id.as_str()));
    assert_eq!(
        manager_snap
            .active_conflicts
            .get(&blob_id)
            .and_then(|c| c.conflicting_blob_id.as_deref()),
        Some(conflict_filename.as_str())
    );
}

// ---------------------------------------------------------------------------
// Deterministic Controlled StorageBackend Wrapper for Watch Race & Error Tests
// ---------------------------------------------------------------------------

struct ChannelSyncStream {
    rx: tokio::sync::mpsc::UnboundedReceiver<Result<SyncEvent, StorageError>>,
}

impl AsyncSyncEventStream for ChannelSyncStream {
    fn poll_next_event(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<SyncEvent, StorageError>>> {
        self.rx.poll_recv(cx)
    }
}

enum WatchBehavior {
    Delegate,
    Fail(StorageError),
    CustomStream(tokio::sync::mpsc::UnboundedReceiver<Result<SyncEvent, StorageError>>),
    PauseThenDelegate {
        arrived: Arc<Notify>,
        release: Arc<Notify>,
    },
}

struct ControlledWatchBackend {
    inner: Arc<InMemoryBlobStore>,
    next_watch: Mutex<Option<WatchBehavior>>,
}

impl ControlledWatchBackend {
    fn new(inner: Arc<InMemoryBlobStore>) -> Self {
        Self {
            inner,
            next_watch: Mutex::new(None),
        }
    }

    fn set_next_watch(&self, behavior: WatchBehavior) {
        *self.next_watch.lock().unwrap() = Some(behavior);
    }
}

impl StorageBackend for ControlledWatchBackend {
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
        self.inner.put_blob_atomic(address, stream, condition)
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
        let behavior = self
            .next_watch
            .lock()
            .unwrap()
            .take()
            .unwrap_or(WatchBehavior::Delegate);
        let inner = Arc::clone(&self.inner);
        let ws = workspace_id.clone();
        Box::pin(async move {
            match behavior {
                WatchBehavior::Delegate => inner.watch_sync_state(&ws).await,
                WatchBehavior::Fail(err) => Err(err),
                WatchBehavior::CustomStream(rx) => {
                    Ok(SyncEventStream::from_stream(ChannelSyncStream { rx }))
                }
                WatchBehavior::PauseThenDelegate { arrived, release } => {
                    arrived.notify_one();
                    release.notified().await;
                    inner.watch_sync_state(&ws).await
                }
            }
        })
    }
}

#[tokio::test]
async fn direct_login_account_switch_purges_prior_watcher_and_binds_sync_snapshot_to_session() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice_cli_cfg = h.work_dir.path().join("alice-acct-cli");
    let bob_cli_cfg = h.work_dir.path().join("bob-acct-cli");
    let alice_email = "alice-acct@veil.test";
    let alice_password = "AliceAcctPassword!2026";
    let alice_passphrase = "AliceAcctKeystore!1234";
    let alice_device = "dev_alice_acct_01";

    let bob_email = "bob-acct@veil.test";
    let bob_password = "BobAcctPassword!2026";
    let bob_passphrase = "BobAcctKeystore!1234";
    let bob_device = "dev_bob_acct_01";

    let (alice_user_id, alice_totp) = h
        .provision_user(
            &alice_cli_cfg,
            alice_email,
            alice_password,
            alice_device,
            alice_passphrase,
        )
        .await;
    let (_bob_user_id, bob_totp) = h
        .provision_user(
            &bob_cli_cfg,
            bob_email,
            bob_password,
            bob_device,
            bob_passphrase,
        )
        .await;

    let ws_a = h
        .create_workspace_with_role(
            &alice_cli_cfg,
            &alice_totp,
            &mut admin,
            &alice_user_id,
            "Alice Secret Vault",
            "editor",
        )
        .await;
    let (_res_a, blob_a) = h
        .encrypt_doc(
            &alice_cli_cfg,
            &ws_a,
            "/Confidential/Board.docx",
            DOC_SENTINEL,
            alice_passphrase,
            &alice_totp,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("shared-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice_cli_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{alice_device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    // 1. Alice logs in, browses Workspace A, and receives a live conflict event.
    h.advance_totp_window();
    let alice_code = h.generate_totp_code(&alice_totp);
    let alice_sess = desktop
        .login(LoginRequest {
            email: alice_email.to_owned(),
            password: SecretText::new(alice_password),
            totp_code: Some(SecretText::new(alice_code)),
        })
        .await
        .unwrap();
    let alice_session_id = alice_sess.session_id.unwrap();

    let _ = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_a.clone(),
                device_id: Some(alice_device.to_owned()),
                passphrase: Some(SecretText::new(alice_passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();

    let storage_ws_a = StorageWorkspaceId::new(&ws_a).unwrap();
    let addr_a = BlobAddress::new(storage_ws_a.clone(), BlobId::new(&blob_a).unwrap());
    mem_store.emit_conflict_event(
        &addr_a,
        ConflictDetail::new(
            Some(VersionToken::from_revision(1)),
            Some(VersionToken::from_revision(2)),
        ),
    );
    let _ = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let alice_snap = sync_manager.snapshot_for_session(alice_session_id);
    assert!(alice_snap.watching);
    assert_eq!(alice_snap.state, SyncStatusKind::Conflict);
    assert!(alice_snap.active_conflicts.contains_key(&blob_a));

    // 2. Bob logs in directly via `DesktopAppState::login()` (PendingTotp first, then full auth).
    let bob_pending = desktop
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_password),
            totp_code: None,
        })
        .await
        .unwrap();
    assert_eq!(bob_pending.status, SessionLifecycleStatus::PendingTotp);
    // Alice's watcher MUST already be stopped on PendingTotp transition!
    assert!(!sync_manager.is_watching());
    assert!(sync_manager.active_workspace_id().is_none());

    h.advance_totp_window();
    let bob_code = h.generate_totp_code(&bob_totp);
    let bob_sess = desktop
        .login(LoginRequest {
            email: bob_email.to_owned(),
            password: SecretText::new(bob_password),
            totp_code: Some(SecretText::new(bob_code)),
        })
        .await
        .unwrap();
    let bob_session_id = bob_sess.session_id.unwrap();
    assert_ne!(bob_session_id, alice_session_id);

    // Bob's session-bound sync snapshot MUST be completely clean/empty.
    let bob_snap = sync_manager.snapshot_for_session(bob_session_id);
    assert!(!bob_snap.watching);
    assert!(bob_snap.workspace_id.is_none());
    assert_eq!(bob_snap.state, SyncStatusKind::Idle);
    assert!(bob_snap.active_conflicts.is_empty());
    assert!(bob_snap.blob_states.is_empty());

    // Emitting a new event on Alice's Workspace A MUST NOT reach the sink.
    mem_store.emit_sync_event(&storage_ws_a, None, SyncState::Syncing, None);
    assert!(timeout(Duration::from_millis(80), rx.recv()).await.is_err());

    // Defense-in-depth: even without a purge hook, `snapshot_for_session` with a foreign
    // session ID clears any mismatched watcher and returns an empty default snapshot.
    let unhooked_manager = Arc::new(WorkspaceSyncManager::new());
    let _ = unhooked_manager
        .start_watch(&desktop, &ws_a, Arc::clone(&sink_dyn))
        .await
        .unwrap();
    assert!(unhooked_manager.is_watching());
    let foreign_snap = unhooked_manager.snapshot_for_session(uuid::Uuid::new_v4());
    assert!(!foreign_snap.watching);
    assert!(foreign_snap.workspace_id.is_none());
    assert_eq!(foreign_snap.state, SyncStatusKind::Idle);
    assert!(!unhooked_manager.is_watching());
}

#[tokio::test]
async fn open_document_session_completing_during_browse_workspace_switch_is_purged() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("doc-race-cli");
    let email = "doc-race@veil.test";
    let password = "DocRacePassword!2026";
    let passphrase = "DocRaceKeystore!1234";
    let device = "dev_doc_race_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_a = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Race Alpha",
            "editor",
        )
        .await;
    let ws_b = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Race Beta",
            "editor",
        )
        .await;
    let (res_a, _blob_a) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_a,
            "/Alpha/Secret.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;
    let (_res_b, _blob_b) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_b,
            "/Beta/Memo.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("doc-race-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);
    h.copy_sync_blobs_into_memory_store(&ws_b, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, _rx) = ChannelSyncEventSink::channel();

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    // 1. Pause `open_document_session(ws_a)` right after server envelope retrieval.
    let (open_arrived, open_release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let open_task = {
        let desktop = Arc::clone(&desktop);
        let ws_a = ws_a.clone();
        let res_a = res_a.clone();
        tokio::spawn(async move {
            desktop
                .open_document_session(OpenDocumentSessionRequest {
                    workspace_id: ws_a,
                    resource_id: res_a,
                    device_id: None,
                    passphrase: Some(SecretText::new(passphrase)),
                    read_only: false,
                    skip_edit_lease: false,
                })
                .await
        })
    };
    open_arrived.notified().await;

    // 2. Start `browse_workspace_tree(ws_b)` and pause it after its pre-`.await` purge.
    let (browse_arrived, browse_release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let browse_task = {
        let sync_manager = Arc::clone(&sync_manager);
        let desktop = Arc::clone(&desktop);
        let ws_b = ws_b.clone();
        tokio::spawn(async move {
            sync_manager
                .browse_workspace_tree(
                    &desktop,
                    BrowseWorkspaceRequest {
                        workspace_id: ws_b,
                        device_id: None,
                        passphrase: Some(SecretText::new(passphrase)),
                    },
                    sink,
                )
                .await
        })
    };
    browse_arrived.notified().await;

    // 3. Release `open_document_session(ws_a)` while `browse_workspace_tree(ws_b)` is mid-flight:
    //    `browse_workspace_tree(ws_b)` already bumped `workspace_switch_epoch` and scoped active
    //    workspace to `ws_b` pre-`.await`, so the stale `ws_a` open MUST fail closed immediately!
    open_release.notify_one();
    let pre_started_res = open_task.await.unwrap();
    assert!(
        matches!(pre_started_res, Err(DesktopError::SessionLocked(_))),
        "stale ws_a open must be rejected by workspace-switch epoch guard, got {pre_started_res:?}"
    );
    assert_eq!(desktop.open_document_session_count(), 0);

    // 4. Also exercise a second `open_document_session(ws_a)` started AFTER `browse_workspace_tree(ws_b)`'s
    //    pre-`.await` purge and completing BEFORE `ws_b` finishes: post-`.await` foreign-workspace
    //    purge MUST still scrub `ws_a`'s decrypted session when `ws_b` commits!
    let opened_mid = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_a.clone(),
            resource_id: res_a.clone(),
            device_id: None,
            passphrase: Some(SecretText::new(passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(opened_mid.workspace_id, ws_a);
    assert_eq!(desktop.open_document_session_count(), 1);

    // 5. Resume `browse_workspace_tree(ws_b)` — post-`.await` foreign-workspace purge MUST scrub `ws_a`'s doc!
    browse_release.notify_one();
    let tree_b = browse_task.await.unwrap().unwrap();
    assert_eq!(tree_b.workspace_id, ws_b);
    assert_eq!(tree_b.purged_previous_document_sessions, 1);
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(desktop.session_state().open_document_sessions.len(), 0);
}

#[tokio::test]
async fn browse_workspace_tree_interrupted_by_switch_workspace_fails_closed() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("switch-race-cli");
    let email = "switch-race@veil.test";
    let password = "SwitchRacePassword!2026";
    let passphrase = "SwitchRaceKeystore!1234";
    let device = "dev_switch_race_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_a = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Switch Alpha",
            "editor",
        )
        .await;
    let _ = h
        .encrypt_doc(
            &cli_cfg,
            &ws_a,
            "/Alpha/Doc.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("switch-race-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    // Pause `browse_workspace_tree(ws_a)` mid-flight, then invoke `switch_workspace(None)`.
    let (arrived, release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let browse_task = {
        let sync_manager = Arc::clone(&sync_manager);
        let desktop = Arc::clone(&desktop);
        let ws_a = ws_a.clone();
        let sink_for_task: Arc<dyn WorkspaceSyncEventSink> =
            Arc::clone(&sink) as Arc<dyn WorkspaceSyncEventSink>;
        tokio::spawn(async move {
            sync_manager
                .browse_workspace_tree(
                    &desktop,
                    BrowseWorkspaceRequest {
                        workspace_id: ws_a,
                        device_id: None,
                        passphrase: Some(SecretText::new(passphrase)),
                    },
                    sink_for_task,
                )
                .await
        })
    };

    arrived.notified().await;
    let _ = sync_manager
        .switch_workspace(
            &desktop,
            SwitchWorkspaceRequest {
                target_workspace_id: None,
            },
        )
        .unwrap();
    release.notify_one();

    let res = browse_task.await.unwrap();
    assert!(
        matches!(res, Err(DesktopError::SessionLocked(_))),
        "interrupted browse must fail closed, got {res:?}"
    );
    assert!(!sync_manager.is_watching());
    assert!(sync_manager.active_workspace_id().is_none());
    assert_eq!(Arc::strong_count(&sink), 1);

    let storage_ws_a = StorageWorkspaceId::new(&ws_a).unwrap();
    mem_store.emit_sync_event(&storage_ws_a, None, SyncState::Syncing, None);
    assert!(timeout(Duration::from_millis(80), rx.recv()).await.is_err());
}

#[tokio::test]
async fn superseded_concurrent_browse_workspace_tree_preserves_newer_watcher() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("superseded-cli");
    let email = "superseded@veil.test";
    let password = "SupersededPassword!2026";
    let passphrase = "SupersededKeystore!1234";
    let device = "dev_superseded_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_1 = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Workspace One",
            "editor",
        )
        .await;
    let ws_2 = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Workspace Two",
            "editor",
        )
        .await;
    let _ = h
        .encrypt_doc(
            &cli_cfg,
            &ws_1,
            "/One/Doc.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;
    let _ = h
        .encrypt_doc(
            &cli_cfg,
            &ws_2,
            "/Two/Doc.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("superseded-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_1, &mem_store);
    h.copy_sync_blobs_into_memory_store(&ws_2, &mem_store);
    let controlled = Arc::new(ControlledWatchBackend::new(Arc::clone(&mem_store)));

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&controlled) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    // Pause `browse_workspace_tree(ws_1)` inside `watch_sync_state` (after listing succeeded).
    let watch_arrived = Arc::new(Notify::new());
    let watch_release = Arc::new(Notify::new());
    controlled.set_next_watch(WatchBehavior::PauseThenDelegate {
        arrived: Arc::clone(&watch_arrived),
        release: Arc::clone(&watch_release),
    });

    let browse_1 = {
        let sync_manager = Arc::clone(&sync_manager);
        let desktop = Arc::clone(&desktop);
        let ws_1 = ws_1.clone();
        let sink_1 = Arc::clone(&sink_dyn);
        tokio::spawn(async move {
            sync_manager
                .browse_workspace_tree(
                    &desktop,
                    BrowseWorkspaceRequest {
                        workspace_id: ws_1,
                        device_id: None,
                        passphrase: Some(SecretText::new(passphrase)),
                    },
                    sink_1,
                )
                .await
        })
    };

    watch_arrived.notified().await;

    // While `ws_1` is awaiting `watch_sync_state`, `ws_2` supersedes it and commits cleanly.
    let tree_2 = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_2.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(tree_2.workspace_id, ws_2);
    assert!(sync_manager.is_watching());
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_2.as_str())
    );

    // Release superseded `ws_1`: it MUST fail closed WITHOUT tearing down `ws_2`'s watcher!
    watch_release.notify_one();
    let res_1 = browse_1.await.unwrap();
    assert!(
        matches!(res_1, Err(DesktopError::SessionLocked(_))),
        "superseded browse_1 must return SessionLocked, got {res_1:?}"
    );
    assert!(sync_manager.is_watching());
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_2.as_str())
    );

    // Prove `ws_2`'s watcher is still live and receiving events.
    let storage_ws_2 = StorageWorkspaceId::new(&ws_2).unwrap();
    mem_store.emit_sync_event(&storage_ws_2, None, SyncState::Syncing, None);
    let evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evt.workspace_id, ws_2);
    assert_eq!(evt.state, SyncStatusKind::Syncing);
    assert!(evt.watching);
}

#[tokio::test]
async fn terminal_sync_stream_error_clears_watching_and_degraded_offline_persists_snapshot() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("stream-err-cli");
    let email = "stream-err@veil.test";
    let password = "StreamErrPassword!2026";
    let passphrase = "StreamErrKeystore!1234";
    let device = "dev_stream_err_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_id = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Stream Error Vault",
            "editor",
        )
        .await;
    let _ = h
        .encrypt_doc(
            &cli_cfg,
            &ws_id,
            "/Notes/Plan.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("stream-err-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_id, &mem_store);
    let controlled = Arc::new(ControlledWatchBackend::new(Arc::clone(&mem_store)));

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&controlled) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let sess = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();
    let session_id = sess.session_id.unwrap();

    // Part A: Fatal SyncEventStream error MUST clear `watching` to false and preserve error_message.
    let (err_tx, err_rx) = tokio::sync::mpsc::unbounded_channel();
    controlled.set_next_watch(WatchBehavior::CustomStream(err_rx));
    let tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert!(tree.sync_snapshot.watching);
    assert!(sync_manager.is_watching());

    err_tx
        .send(Err(StorageError::BackendUnavailable(
            "simulated fatal watcher error".to_owned(),
        )))
        .unwrap();
    let fatal_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fatal_evt.state, SyncStatusKind::Error);
    assert!(!fatal_evt.watching);
    assert_eq!(
        fatal_evt.error_message.as_deref(),
        Some("storage backend unavailable: simulated fatal watcher error")
    );

    assert!(!sync_manager.is_watching());
    let snap_after_err = sync_manager.snapshot_for_session(session_id);
    assert!(!snap_after_err.watching);
    assert_eq!(snap_after_err.state, SyncStatusKind::Error);
    assert_eq!(
        snap_after_err.error_message.as_deref(),
        Some("storage backend unavailable: simulated fatal watcher error")
    );

    // Part B: Degraded Offline fallback on `watch_sync_state` MUST persist into WorkspaceSyncManager.
    controlled.set_next_watch(WatchBehavior::Fail(StorageError::Offline(
        "network offline".to_owned(),
    )));
    let offline_tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert!(!offline_tree.sync_snapshot.watching);
    assert_eq!(offline_tree.sync_snapshot.state, SyncStatusKind::Offline);
    assert_eq!(
        offline_tree.sync_snapshot.workspace_id.as_deref(),
        Some(ws_id.as_str())
    );

    let manager_offline = sync_manager.snapshot_for_session(session_id);
    assert_eq!(manager_offline, offline_tree.sync_snapshot);

    // Part C (Low #11b): Clean SyncEventStream `None` EOF MUST emit `watching: false`
    // and transition `WorkspaceSyncManager` out of active watching state cleanly.
    let (eof_tx, eof_rx) = tokio::sync::mpsc::unbounded_channel();
    controlled.set_next_watch(WatchBehavior::CustomStream(eof_rx));
    let eof_tree = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert!(eof_tree.sync_snapshot.watching);
    assert!(sync_manager.is_watching());

    drop(eof_tx);
    let eof_evt = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(eof_evt.workspace_id, ws_id);
    assert!(!eof_evt.watching);
    assert_eq!(eof_evt.state, SyncStatusKind::Synced);
    assert!(eof_evt.error_message.is_none());
    assert!(eof_evt.sequence >= 1);

    assert!(!sync_manager.is_watching());
    let snap_after_eof = sync_manager.snapshot_for_session(session_id);
    assert!(!snap_after_eof.watching);
    assert_eq!(snap_after_eof.state, SyncStatusKind::Synced);
    assert!(snap_after_eof.error_message.is_none());
}

#[tokio::test]
async fn logout_purges_sync_watcher_before_remote_http_completes() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("logout-gate-cli");
    let email = "logout-gate@veil.test";
    let password = "LogoutGatePassword!2026";
    let passphrase = "LogoutGateKeystore!1234";
    let device = "dev_logout_gate_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_id = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Logout Gate Vault",
            "editor",
        )
        .await;
    let (res_id, _blob_id) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_id,
            "/Notes/Brief.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("logout-gate-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_id, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, mut rx) = ChannelSyncEventSink::channel();

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> =
        Arc::clone(&sink) as Arc<dyn WorkspaceSyncEventSink>;
    let _ = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_id.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            sink_dyn,
        )
        .await
        .unwrap();
    let _ = desktop
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id,
            device_id: None,
            passphrase: Some(SecretText::new(passphrase)),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert!(sync_manager.is_watching());
    assert_eq!(desktop.open_document_session_count(), 1);

    // Pause `/v1/auth/logout` HTTP response in-flight.
    let (arrived, release) = h.gate.arm("/v1/auth/logout");
    let logout_task = {
        let desktop = Arc::clone(&desktop);
        tokio::spawn(async move { desktop.logout().await })
    };

    arrived.notified().await;

    // While `/v1/auth/logout` is STILL in-flight, local watcher & open docs MUST already be purged!
    assert!(!sync_manager.is_watching());
    assert!(sync_manager.active_workspace_id().is_none());
    assert_eq!(desktop.open_document_session_count(), 0);
    let storage_ws = StorageWorkspaceId::new(&ws_id).unwrap();
    mem_store.emit_sync_event(&storage_ws, None, SyncState::Syncing, None);
    assert!(timeout(Duration::from_millis(80), rx.recv()).await.is_err());

    // Now release the HTTP logout call and verify remote revocation still succeeds.
    release.notify_one();
    let logout_res = logout_task.await.unwrap().unwrap();
    assert!(logout_res.session_revoked);
    assert_eq!(logout_res.purged_document_sessions, 1);
    assert_eq!(Arc::strong_count(&sink), 1);
}

#[tokio::test]
async fn open_document_session_completing_after_switch_workspace_none_is_rejected_and_purged() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("r2-1a-cli");
    let email = "r2-1a@veil.test";
    let password = "ProbeR21aPassword!2026";
    let passphrase = "ProbeR21aKeystore!1234";
    let device = "dev_r2_1a_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_a = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Probe Alpha",
            "editor",
        )
        .await;
    let (res_a, _blob_a) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_a,
            "/Alpha/Secret.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("r2-1a-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, _rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let _ = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_a.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_a.as_str())
    );

    // 1. Pause `open_document_session(ws_a)` mid-flight via PathGate.
    let (open_arrived, open_release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let open_task = {
        let desktop = Arc::clone(&desktop);
        let ws_a = ws_a.clone();
        let res_a = res_a.clone();
        tokio::spawn(async move {
            desktop
                .open_document_session(OpenDocumentSessionRequest {
                    workspace_id: ws_a,
                    resource_id: res_a,
                    device_id: None,
                    passphrase: Some(SecretText::new(passphrase)),
                    read_only: false,
                    skip_edit_lease: false,
                })
                .await
        })
    };
    open_arrived.notified().await;

    // 2. Complete `switch_workspace(None)` while `open_document_session(ws_a)` is paused.
    let switch_res = sync_manager
        .switch_workspace(
            &desktop,
            SwitchWorkspaceRequest {
                target_workspace_id: None,
            },
        )
        .unwrap();
    assert!(switch_res.watcher_stopped);
    assert!(sync_manager.active_workspace_id().is_none());
    assert_eq!(desktop.open_document_session_count(), 0);

    // 3. Release `open_document_session(ws_a)` — MUST fail closed and purge plaintext!
    open_release.notify_one();
    let open_res = open_task.await.unwrap();
    assert!(
        matches!(open_res, Err(DesktopError::SessionLocked(_))),
        "expected SessionLocked after switch_workspace(None), got {open_res:?}"
    );
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(desktop.session_state().open_document_sessions.len(), 0);
    assert!(sync_manager.active_workspace_id().is_none());
}

#[tokio::test]
async fn open_document_session_completing_after_browse_workspace_b_is_rejected_and_purged() {
    let h = BrowserTestHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let cli_cfg = h.work_dir.path().join("r2-1b-cli");
    let email = "r2-1b@veil.test";
    let password = "ProbeR21bPassword!2026";
    let passphrase = "ProbeR21bKeystore!1234";
    let device = "dev_r2_1b_01";

    let (user_id, totp_secret) = h
        .provision_user(&cli_cfg, email, password, device, passphrase)
        .await;
    let ws_a = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Probe Alpha B",
            "editor",
        )
        .await;
    let ws_b = h
        .create_workspace_with_role(
            &cli_cfg,
            &totp_secret,
            &mut admin,
            &user_id,
            "Probe Beta B",
            "editor",
        )
        .await;
    let (res_a, _blob_a) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_a,
            "/Alpha/Secret.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;
    let (_res_b, _blob_b) = h
        .encrypt_doc(
            &cli_cfg,
            &ws_b,
            "/Beta/Memo.txt",
            DOC_SENTINEL,
            passphrase,
            &totp_secret,
        )
        .await;

    let desktop_cfg = h.work_dir.path().join("r2-1b-desktop");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        cli_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
        desktop_cfg
            .join("devices")
            .join(format!("{device}.keystore.json")),
    )
    .unwrap();

    let mem_store = Arc::new(InMemoryBlobStore::new());
    h.copy_sync_blobs_into_memory_store(&ws_a, &mem_store);
    h.copy_sync_blobs_into_memory_store(&ws_b, &mem_store);

    let desktop = h.desktop_state(&desktop_cfg);
    desktop.set_storage_backend(Some(Arc::clone(&mem_store) as Arc<dyn StorageBackend>));
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _hook_id = sync_manager.attach_purge_hook(&desktop);
    let (sink, _rx) = ChannelSyncEventSink::channel();
    let sink_dyn: Arc<dyn WorkspaceSyncEventSink> = sink;

    h.advance_totp_window();
    let code = h.generate_totp_code(&totp_secret);
    let _ = desktop
        .login(LoginRequest {
            email: email.to_owned(),
            password: SecretText::new(password),
            totp_code: Some(SecretText::new(code)),
        })
        .await
        .unwrap();

    let _ = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_a.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_a.as_str())
    );

    // 1. Pause `open_document_session(ws_a)` mid-flight via PathGate.
    let (open_arrived, open_release) = h.gate.arm("/v1/keys/envelopes/retrieve");
    let open_task = {
        let desktop = Arc::clone(&desktop);
        let ws_a = ws_a.clone();
        let res_a = res_a.clone();
        tokio::spawn(async move {
            desktop
                .open_document_session(OpenDocumentSessionRequest {
                    workspace_id: ws_a,
                    resource_id: res_a,
                    device_id: None,
                    passphrase: Some(SecretText::new(passphrase)),
                    read_only: false,
                    skip_edit_lease: false,
                })
                .await
        })
    };
    open_arrived.notified().await;

    // 2. Complete `browse_workspace_tree(ws_b)` while `open_document_session(ws_a)` is paused.
    let tree_b = sync_manager
        .browse_workspace_tree(
            &desktop,
            BrowseWorkspaceRequest {
                workspace_id: ws_b.clone(),
                device_id: None,
                passphrase: Some(SecretText::new(passphrase)),
            },
            Arc::clone(&sink_dyn),
        )
        .await
        .unwrap();
    assert_eq!(tree_b.workspace_id, ws_b);
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_b.as_str())
    );
    assert_eq!(desktop.open_document_session_count(), 0);

    // 3. Release `open_document_session(ws_a)` — MUST fail closed and purge plaintext!
    open_release.notify_one();
    let open_res = open_task.await.unwrap();
    assert!(
        matches!(open_res, Err(DesktopError::SessionLocked(_))),
        "expected SessionLocked after browse_workspace_tree(ws_b), got {open_res:?}"
    );
    assert_eq!(desktop.open_document_session_count(), 0);
    assert_eq!(desktop.session_state().open_document_sessions.len(), 0);
    assert_eq!(
        sync_manager.active_workspace_id().as_deref(),
        Some(ws_b.as_str())
    );
}
