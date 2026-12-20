//! End-to-end integration tests for Story #189: Rust Encrypted Draft Autosave Engine &
//! Fail-Closed Recovery IPC across all 3 editors (Basic, Rich Office / mock-LOK, Markdown Wiki)
//! against a Keystore v3, post-quantum hybrid KEM, DPoP-enforced `veil-server`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request as AxumRequest;
use axum::http::StatusCode as AxumStatusCode;
use axum::response::{IntoResponse, Response as AxumResponse};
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
    Cli, CliClock, EncryptedDeviceKeystore, HybridSignedDeviceKeypair, KEYSTORE_FORMAT_VERSION_V3,
    ScriptedSecretInput, SecretText, SessionStore, UnlockedDeviceKeypair, VeilApiClient,
    run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, ClientKeyPair, HybridClientKeyPair, KdfParams, KeyWrapAlgorithm, MemoryLockPolicy,
    PACKED_V3_KEYSTORE_PLAINTEXT_LEN, PurgeRegistry, SecretBuffer,
};
use veil_desktop::{
    CreateOfficeDocumentRequest, CreateWikiPageRequest, CreateWorkspaceFolderRequest,
    DeleteWorkspaceItemRequest, DesktopAppState, DesktopError, DesktopRuntimeConfig,
    DiscardDocumentDraftRequest, DisplayProtectionConfig, DisplayProtectionEnforcement,
    DisplayProtectionManager, DraftEditorKind, DraftMetadata, EditableDocumentContent,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorPersistenceHardening, EditorRuntimeManager, EditorSaveDocumentRequest,
    ListRecoverableDraftsRequest, LoginRequest, LokBridgeConfig, LokBridgeManager, LokEventSink,
    LokOpenDocumentRequest, LokPostKeyRequest, LokSetCellFormulaRequest, LokWorkerLaunchMode,
    NoopLokEventSink, OfficeDocumentFormat, OpenDocumentSessionRequest,
    ParseActiveWikiDocumentRequest, ReportWatermarkFailClosedRequest, RestoreDocumentDraftRequest,
    RevokeDocumentAccessRequest, SaveDocumentDraftRequest, SessionLifecycleStatus,
    ShareDocumentWithUserRequest, StorageBackendConfig, UnlockVaultRequest,
    UploadWorkspaceFilesRequest, VerifyTotpRequest, WatermarkState, WorkspaceItemKind,
    create_office_document_inner, create_workspace_folder_inner, delete_workspace_item_inner,
    discard_document_draft_inner, list_recoverable_drafts_inner,
    lock_session_with_bounded_draft_flush, report_watermark_fail_closed_inner,
    restore_document_draft_inner, save_document_draft_inner,
    upload_workspace_files_from_paths_inner, wiki_create_page_inner,
    wiki_parse_active_document_inner,
};
use veil_lok_worker::LokKeyEventType;
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureStatus, MockDisplayCaptureProtector,
};
use veil_server::{
    AbacCondition, AbacEffect, AbacRule, AccessMode, AppState, Argon2Config,
    BOOTSTRAP_TOKEN_HEADER, CapabilityConstraints, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, PolicyStore as _,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "story-189-draft-e2e-bootstrap-token-32";

struct DraftE2eHarness {
    server_url: String,
    clock: Arc<TestClock>,
    policy_store: Arc<InMemoryPolicyStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

struct AdminActor {
    totp_secret: String,
}

struct ProvisionedUser {
    user_id: String,
    email: String,
    password: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

struct DesktopStack {
    state: Arc<DesktopAppState>,
    editor: Arc<EditorRuntimeManager>,
    editor_io: Arc<EditorIoService>,
    lok: Arc<LokBridgeManager>,
}

impl DraftE2eHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "8b".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x8b; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 900;
        config.totp_max_attempts = 20;
        config.totp_rate_limit_window_secs = 180;
        config.require_pq_hybrid_kem = true;
        config.require_device_pop = true;

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            Arc::clone(&policy_store) as Arc<dyn veil_server::PolicyStore>,
            Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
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
            policy_store,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    async fn enforce_workspace_watermark(&self, workspace_id: &str, actor_user_id: &str) {
        let now = self.clock.now();
        let rule = AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(workspace_id).unwrap(),
            resource_id: None,
            effect: AbacEffect::Allow,
            priority: 100,
            condition: AbacCondition::Always,
            capabilities: Some(CapabilityConstraints {
                access_mode: AccessMode::Editable,
                watermark_required: true,
                watermark_label: Some("WATERMARK-TTL-REGRESSION".to_owned()),
                max_session_ttl_secs: None,
            }),
            enabled: true,
            created_by: UserId::new(actor_user_id).unwrap(),
            created_at: now,
            updated_at: now,
        };
        self.policy_store.create_abac_rule(rule).await.unwrap();
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let c = Arc::clone(&self.clock);
        Arc::new(move || c.now())
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(30);
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let secret_bytes = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            None,
            "veil".to_owned(),
        );
        totp.generate(u64::try_from(self.clock.now().timestamp()).unwrap())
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
        let password = "AdminDraftPassword!2026";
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
        let access = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access)
            .json(&json!({ "current_password": password }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret = enroll["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&secret);
        let confirm = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm.status(), StatusCode::OK);

        AdminActor {
            totp_secret: secret,
        }
    }

    async fn assign_workspace_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        target_user_id: &str,
        role: &str,
    ) {
        let admin_cfg = self.work_dir.path().join("cfg_admin_draft_e2e");
        let admin_dev = DeviceId::new("dev_admin_draft_01").unwrap();
        let admin_pass = "AdminDraftDpopPass!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in =
                ScriptedSecretInput::from_stdin_lines(["AdminDraftPassword!2026", &code]);
            let _ = self
                .run_cli(
                    &admin_cfg,
                    &[
                        "login",
                        "--email",
                        "admin@veil.test",
                        "--password-stdin",
                        "--totp-stdin",
                    ],
                    &mut login_in,
                )
                .await;

            self.advance_totp_window();
            let code2 = self.generate_totp_code(&admin.totp_secret);
            let mut enroll_in = ScriptedSecretInput::from_stdin_lines([admin_pass, &code2]);
            let _ = self
                .run_cli(
                    &admin_cfg,
                    &[
                        "device",
                        "enroll",
                        "--device-id",
                        admin_dev.as_str(),
                        "--passphrase-stdin",
                        "--totp-stdin",
                    ],
                    &mut enroll_in,
                )
                .await;
        }

        let store = SessionStore::new(admin_cfg);
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(ks.unlock(&SecretText::new(admin_pass), &reg).unwrap());
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);

        self.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(self.generate_totp_code(&admin.totp_secret)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &WorkspaceId::new(workspace_id).unwrap(),
            &UserId::new(target_user_id).unwrap(),
            role,
        )
        .await
        .unwrap();
        sess.purge();
    }

    async fn provision_user(
        &self,
        tag: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{tag}"));
        self.provision_user_in_dir(config_dir, email, password, device_id, passphrase)
            .await
    }

    async fn provision_user_in_dir(
        &self,
        config_dir: PathBuf,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> ProvisionedUser {
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let user_id = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await["user_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        let mut totp_in = ScriptedSecretInput::from_stdin_lines([password]);
        let totp_secret = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut totp_in,
            )
            .await["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
        let confirm_code = self.generate_totp_code(&totp_secret);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code", &confirm_code],
                &mut empty_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let dev_json = self
            .run_cli(
                &config_dir,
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
        let ks =
            EncryptedDeviceKeystore::load(Path::new(dev_json["keystore_path"].as_str().unwrap()))
                .unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);

        ProvisionedUser {
            user_id,
            email: email.to_owned(),
            password: password.to_owned(),
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
        }
    }

    async fn create_workspace(
        &self,
        admin: &mut AdminActor,
        owner: &ProvisionedUser,
        name: &str,
    ) -> String {
        self.advance_totp_window();
        let code = self.generate_totp_code(&owner.totp_secret);
        let mut create_in = ScriptedSecretInput::from_stdin_lines([code, owner.passphrase.clone()]);
        let ws_id = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--require-pq",
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut create_in,
            )
            .await["workspace_id"]
            .as_str()
            .unwrap()
            .to_owned();
        self.assign_workspace_role(admin, &ws_id, &owner.user_id, "owner")
            .await;

        self.advance_totp_window();
        let code2 = self.generate_totp_code(&owner.totp_secret);
        let mut mount_in = ScriptedSecretInput::from_stdin_lines([code2, owner.passphrase.clone()]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "mount",
                    "--workspace-id",
                    &ws_id,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut mount_in,
            )
            .await;
        ws_id
    }

    async fn grant_workspace_member(
        &self,
        owner: &ProvisionedUser,
        workspace_id: &str,
        member: &ProvisionedUser,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&owner.totp_secret);
        let mut add_in = ScriptedSecretInput::from_stdin_lines([owner.passphrase.clone(), code]);
        let _ = self
            .run_cli(
                &owner.config_dir,
                &[
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    workspace_id,
                    "--user-id",
                    &member.user_id,
                    "--role",
                    role,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_in,
            )
            .await;
    }

    fn build_desktop_stack(&self, config_dir: &Path) -> DesktopStack {
        self.build_desktop_stack_with_server_url(config_dir, &self.server_url)
    }

    fn build_desktop_stack_with_server_url(
        &self,
        config_dir: &Path,
        server_url: &str,
    ) -> DesktopStack {
        let state = Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: server_url.to_owned(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::BestEffort,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap(),
        );
        let editor = Arc::new(
            EditorRuntimeManager::new_with_sandbox_posture(state.sandbox_posture_manager())
                .unwrap(),
        );
        let _ed_hook = editor.attach_to_desktop_state(&state);
        let editor_io = Arc::new(EditorIoService::new());
        let _io_hook = editor_io.attach_to_desktop_state(&state);
        let lok = Arc::new(LokBridgeManager::with_config(
            LokBridgeConfig {
                launch_mode: LokWorkerLaunchMode::InProcessMockPipe,
                ..LokBridgeConfig::default()
            },
            state.sandbox_posture_manager(),
        ));
        let _lok_hook = lok.attach_to_desktop_state(&state, &editor_io);
        DesktopStack {
            state,
            editor,
            editor_io,
            lok,
        }
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        user: &ProvisionedUser,
        unlock_vault: bool,
    ) -> Uuid {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let dto = state
            .login(LoginRequest {
                email: user.email.clone(),
                password: SecretText::new(user.password.clone()),
                totp_code: Some(SecretText::new(code)),
            })
            .await
            .unwrap();
        assert_eq!(dto.status, SessionLifecycleStatus::Authenticated);
        let sid = dto.session_id.expect("authenticated session_id");
        if unlock_vault {
            let unlocked = state
                .unlock_vault(UnlockVaultRequest {
                    passphrase: SecretText::new(user.passphrase.clone()),
                    device_id: Some(user.device_id.clone()),
                })
                .await
                .unwrap();
            assert!(unlocked.vault_unlocked);
        }
        sid
    }

    async fn refresh_step_up(&self, state: &DesktopAppState, user: &ProvisionedUser) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let _ = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
    }
}

/// Scans every file under `root` (recursively) and asserts that ZERO bytes or filenames
/// contain any forbidden plaintext or sensitive filename fragment.
fn assert_zero_plaintext_fragments_on_disk(root: &Path, forbidden_fragments: &[&str]) {
    if !root.exists() {
        return;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            for frag in forbidden_fragments {
                assert!(
                    !name.contains(frag),
                    "forbidden fragment `{frag}` leaked in filename `{name}` under {}",
                    root.display()
                );
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let bytes = fs::read(&path).unwrap_or_default();
                for frag in forbidden_fragments {
                    let needle = frag.as_bytes();
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "forbidden plaintext fragment `{frag}` leaked in file {}",
                        path.display()
                    );
                }
            }
        }
    }
}

// ===========================================================================
// 1. Basic Editor: Autosave (NO TOTP!), Dedup, Crash, Locked/Unlocked List,
//    Restore (dirty=true), Explicit Full Save Auto-Deletes `.vdraft`
// ===========================================================================
#[tokio::test]
async fn e2e_basic_editor_autosave_crash_recovery_restore_and_save_cleanup() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_basic",
            "alice_basic@veil.test",
            "AliceBasicPw!2026",
            "dev_alice_basic_v3",
            "AliceBasicKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Basic Drafts Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;

    // Upload a `.txt` document.
    let tmp_upload_dir = tempfile::tempdir().unwrap();
    let txt_path = tmp_upload_dir.path().join("Quarterly_Board_Notes.txt");
    fs::write(&txt_path, b"Initial Q1 board notes.\n").unwrap();
    h.refresh_step_up(&stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_path],
    )
    .await
    .unwrap();
    assert_eq!(uploaded.uploaded.len(), 1);
    let res_id = uploaded.uploaded[0].resource_id.clone();

    // Open in Basic Editor and apply unsaved edits.
    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    let secret_draft_body = "CONFIDENTIAL_BASIC_CANARY_9981: Unsaved merger notes.\n";
    let edited = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: secret_draft_body.to_owned(),
                },
            },
        )
        .unwrap();
    assert!(edited.dirty);

    // Reject `markdown_content` on non-Markdown Basic session (zero plaintext over IPC!).
    let md_reject = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: Some(SecretText::new("should never cross IPC for txt".to_owned())),
            force: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(md_reject, DesktopError::InvalidInput(_)));

    // Advance clock PAST `step_up_ttl_secs` (300s) -> `save_document_draft` MUST STILL SUCCEED
    // without demanding fresh TOTP step-up!
    h.clock.advance_secs(360);
    let saved1 = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved1.saved);
    assert!(!saved1.skipped_unchanged);
    assert_eq!(saved1.editor_kind, DraftEditorKind::Basic);
    assert_eq!(
        saved1.kem_algorithm,
        KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm
    );

    // Assert zero plaintext / filename leakage on disk under `<config_dir>/drafts`.
    assert_zero_plaintext_fragments_on_disk(
        &alice.config_dir.join("drafts"),
        &[
            "CONFIDENTIAL_BASIC_CANARY_9981",
            "Quarterly_Board_Notes",
            "merger notes",
        ],
    );

    // Advance clock 10s and save again with identical content -> MUST skip redundant disk write!
    h.clock.advance_secs(10);
    let saved2 = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!saved2.saved);
    assert!(saved2.skipped_unchanged);
    assert_eq!(saved2.updated_at, saved1.updated_at);
    assert_eq!(saved2.draft_id, saved1.draft_id);

    // Simulate sudden process crash: drop entire desktop stack and spin up fresh instances!
    drop(stack);
    let recovered_stack = h.build_desktop_stack(&alice.config_dir);

    // Re-login WITHOUT unlocking vault -> `list_recoverable_drafts` returns strictly opaque fields!
    let sid2 = h.login_desktop(&recovered_stack.state, &alice, false).await;
    let locked_list = list_recoverable_drafts_inner(
        &recovered_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert!(!locked_list.vault_unlocked);
    assert_eq!(locked_list.drafts.len(), 1);
    assert!(locked_list.drafts[0].metadata_locked);
    assert!(locked_list.drafts[0].original_filename.is_none());
    assert!(locked_list.drafts[0].virtual_path.is_none());
    assert_eq!(locked_list.drafts[0].draft_id, saved1.draft_id);

    // Calling `restore_document_draft` while vault locked MUST fail with `VaultLocked`
    // AND preserve the `.vdraft` file intact!
    let locked_restore_err = restore_document_draft_inner(
        &recovered_stack.state,
        &recovered_stack.editor,
        &recovered_stack.editor_io,
        &recovered_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(locked_restore_err, DesktopError::VaultLocked(_)));

    // Unlock vault -> `list_recoverable_drafts` decrypts filename/path with `metadata_locked: false`.
    let _ = recovered_stack
        .state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    let unlocked_list = list_recoverable_drafts_inner(
        &recovered_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: Some(res_id.clone()),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert!(unlocked_list.vault_unlocked);
    assert_eq!(unlocked_list.drafts.len(), 1);
    assert!(!unlocked_list.drafts[0].metadata_locked);
    assert_eq!(
        unlocked_list.drafts[0].original_filename.as_deref(),
        Some("Quarterly_Board_Notes.txt")
    );
    assert_eq!(
        unlocked_list.drafts[0].editor_kind,
        Some(DraftEditorKind::Basic)
    );

    // Restore draft -> loaded into Basic Editor marked `dirty = true`, `live_version_changed = false`.
    let restored = restore_document_draft_inner(
        &recovered_stack.state,
        &recovered_stack.editor,
        &recovered_stack.editor_io,
        &recovered_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(restored.dirty);
    assert!(!restored.live_version_changed);
    assert_eq!(restored.editor_kind, DraftEditorKind::Basic);
    let buf = restored.editor_buffer.expect("Basic editor buffer");
    assert!(buf.dirty);
    match &buf.content {
        EditableDocumentContent::Txt { text } => assert_eq!(text, secret_draft_body),
        other => panic!("expected Txt buffer, got {other:?}"),
    }

    // Explicit full Save commits recovered plaintext and AUTOMATICALLY deletes `.vdraft`!
    let full_save = recovered_stack
        .editor_io
        .save_document(
            &recovered_stack.state,
            &recovered_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: restored.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid2),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(full_save.document_version, 2);

    let after_save_list = list_recoverable_drafts_inner(
        &recovered_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: Some(res_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert!(
        after_save_list.drafts.is_empty(),
        "explicit full Save MUST auto-delete local .vdraft"
    );
}

// ===========================================================================
// 2. Rich Office (LOK / InProcessMockPipe): Host-Side Export, Crash Recovery,
//    In-Place Reload, Save Cleanup & LibreOffice Persistence Hardening Intact
// ===========================================================================
#[tokio::test]
async fn e2e_lok_mock_pipe_autosave_crash_recovery_restore_and_save_cleanup() {
    // Verify LibreOffice persistence hardening remains 100% disabled!
    let hardening = EditorPersistenceHardening::hardened();
    assert!(hardening.disable_autosave);
    assert!(hardening.disable_crash_recovery_dumps);
    hardening.validate().unwrap();

    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_lok",
            "alice_lok@veil.test",
            "AliceLokPw!2026",
            "dev_alice_lok_v3",
            "AliceLokKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "LOK Drafts Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    // Create a `.docx` and `.xlsx` via `create_office_document_inner`.
    let created_docx = create_office_document_inner(
        &stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "Project_Aurora_Spec".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let created_xlsx = create_office_document_inner(
        &stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "Forecast_2026".to_owned(),
            format: OfficeDocumentFormat::Xlsx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    // Open `.docx` in mock-LOK and type keystrokes.
    let lok_docx = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(created_docx.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let docx_doc_id = lok_docx.document.document_session_id;
    assert_eq!(stack.lok.is_document_dirty(docx_doc_id), Some(false));

    for ch in "AURORA_LOK_CANARY_77".chars() {
        let _ = stack
            .lok
            .post_key(
                &stack.state,
                &NoopLokEventSink,
                LokPostKeyRequest {
                    document_session_id: docx_doc_id,
                    event_type: LokKeyEventType::KeyInput,
                    char_code: i32::try_from(ch as u32).unwrap(),
                    key_code: 0,
                    expected_session_id: Some(sid),
                },
            )
            .await
            .unwrap();
    }
    assert_eq!(stack.lok.is_document_dirty(docx_doc_id), Some(true));

    // Verify `markdown_content` is strictly rejected for LOK sessions (zero IPC plaintext!).
    let lok_md_err = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: docx_doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: Some(SecretText::new("forbidden for LOK".to_owned())),
            force: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(lok_md_err, DesktopError::InvalidInput(_)));

    // Save LOK `.docx` draft strictly host-side.
    let docx_draft = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: docx_doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(docx_draft.saved);
    assert_eq!(docx_draft.editor_kind, DraftEditorKind::RichOffice);

    // Open `.xlsx` in mock-LOK, set a Calc cell formula, and save draft.
    let lok_xlsx = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(created_xlsx.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let xlsx_doc_id = lok_xlsx.document.document_session_id;
    let _ = stack
        .lok
        .set_cell_formula(
            &stack.state,
            &NoopLokEventSink,
            LokSetCellFormulaRequest {
                document_session_id: xlsx_doc_id,
                cell_address: Some("C3".to_owned()),
                formula: SecretText::new("=SUM(A1:A2)+9001".to_owned()),
                expected_session_id: Some(sid),
            },
        )
        .await
        .unwrap();
    let xlsx_draft = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: xlsx_doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(xlsx_draft.saved);
    assert_eq!(xlsx_draft.editor_kind, DraftEditorKind::RichOffice);

    // Zero plaintext/filename leakage on disk.
    assert_zero_plaintext_fragments_on_disk(
        &alice.config_dir.join("drafts"),
        &[
            "AURORA_LOK_CANARY_77",
            "Project_Aurora_Spec",
            "Forecast_2026",
            "SUM(A1:A2)+9001",
        ],
    );

    // Simulate crash: tear down workers & drop stack!
    drop(stack);
    let recovered = h.build_desktop_stack(&alice.config_dir);
    let sid2 = h.login_desktop(&recovered.state, &alice, true).await;

    let listed = list_recoverable_drafts_inner(
        &recovered.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert_eq!(listed.drafts.len(), 2);
    assert!(
        listed
            .drafts
            .iter()
            .all(|d| d.editor_kind == Some(DraftEditorKind::RichOffice) && !d.metadata_locked)
    );

    // Post-crash restore `.docx` into a fresh mock-LOK worker marked `dirty = true`.
    let restored_docx = restore_document_draft_inner(
        &recovered.state,
        &recovered.editor,
        &recovered.editor_io,
        &recovered.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: created_docx.resource_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(restored_docx.dirty);
    assert!(!restored_docx.live_version_changed);
    assert_eq!(restored_docx.editor_kind, DraftEditorKind::RichOffice);
    assert!(restored_docx.lok_session.is_some());
    let restored_docx_id = restored_docx.document.document_session_id;
    assert_eq!(
        recovered.lok.is_document_dirty(restored_docx_id),
        Some(true)
    );

    // Also test in-place reload (`document_session_id: Some(...)`) on an already-open `.xlsx` LOK worker!
    let live_xlsx = recovered
        .lok
        .open_document(
            &recovered.state,
            &recovered.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(created_xlsx.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid2),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let live_xlsx_id = live_xlsx.document.document_session_id;
    assert_eq!(recovered.lok.is_document_dirty(live_xlsx_id), Some(false));

    let restored_xlsx_inplace = restore_document_draft_inner(
        &recovered.state,
        &recovered.editor,
        &recovered.editor_io,
        &recovered.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: created_xlsx.resource_id.clone(),
            document_session_id: Some(live_xlsx_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        restored_xlsx_inplace.document.document_session_id,
        live_xlsx_id
    );
    assert_eq!(recovered.lok.is_document_dirty(live_xlsx_id), Some(true));

    // Explicit `lok_bridge.save_document` persists recovered edits, clears `dirty = false`,
    // and deletes `.vdraft` automatically!
    let save_docx = recovered
        .lok
        .save_document(
            &recovered.state,
            &recovered.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: restored_docx_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid2),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(save_docx.document_version, 2);
    assert_eq!(
        recovered.lok.is_document_dirty(restored_docx_id),
        Some(false)
    );

    // Re-open committed `.docx` plaintext from DesktopAppState and verify `AURORA_LOK_CANARY_77` persisted!
    let _ = recovered
        .state
        .with_editable_document_plaintext(restored_docx_id, Some(sid2), |_, bytes| {
            let needle = b"AURORA_LOK_CANARY_77";
            assert!(
                bytes.windows(needle.len()).any(|w| w == needle),
                "explicit LOK Save MUST persist recovered draft bytes"
            );
            Ok(())
        })
        .unwrap();

    // `.docx` draft is gone; `.xlsx` draft remains until saved.
    let remaining = list_recoverable_drafts_inner(
        &recovered.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert_eq!(remaining.drafts.len(), 1);
    assert_eq!(remaining.drafts[0].resource_id, created_xlsx.resource_id);
}

// ===========================================================================
// 3. Markdown Wiki Editor: Zero-IPC + Validated Markdown Sync, Crash Recovery,
//    AST Parse Compatibility (`wiki_parse_active_document_inner`), Save Cleanup
// ===========================================================================
#[tokio::test]
async fn e2e_markdown_wiki_autosave_crash_recovery_restore_and_save_cleanup() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_wiki",
            "alice_wiki@veil.test",
            "AliceWikiPw!2026",
            "dev_alice_wiki_v3",
            "AliceWikiKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Wiki Drafts Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    let page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.to_owned(),
            virtual_path: "/Engineering/Incident_Runbook.md".to_owned(),
            initial_content: SecretText::new(
                "# Incident Runbook\n\nInitial checklist.\n".to_owned(),
            ),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: page.resource_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    // 1. Test validated `markdown_content` capture path (syncs into EditorRuntimeManager!).
    let wiki_draft_md = "# Incident Runbook\n\n## WIKI_RECOVERY_CANARY_5521\n\n- Escalate P0.\n";
    let saved_wiki = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sid),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new(wiki_draft_md.to_owned())),
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved_wiki.saved);
    assert_eq!(saved_wiki.editor_kind, DraftEditorKind::MarkdownWiki);

    assert_zero_plaintext_fragments_on_disk(
        &alice.config_dir.join("drafts"),
        &["WIKI_RECOVERY_CANARY_5521", "Incident_Runbook"],
    );

    // Crash & recover.
    drop(stack);
    let recovered = h.build_desktop_stack(&alice.config_dir);
    let sid2 = h.login_desktop(&recovered.state, &alice, true).await;

    let restored = restore_document_draft_inner(
        &recovered.state,
        &recovered.editor,
        &recovered.editor_io,
        &recovered.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: page.resource_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(restored.dirty);
    assert_eq!(restored.editor_kind, DraftEditorKind::MarkdownWiki);
    let restored_doc_id = restored.document.document_session_id;

    // `wiki_parse_active_document_inner` MUST immediately parse the recovered dirty Markdown AST!
    let parsed = wiki_parse_active_document_inner(
        &recovered.state,
        &recovered.editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: restored_doc_id,
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert!(
        parsed
            .toc
            .iter()
            .any(|entry| entry.text.contains("WIKI_RECOVERY_CANARY_5521")),
        "parsed Wiki AST must include recovered heading"
    );

    // Explicit Save deletes `.vdraft`.
    let _ = recovered
        .editor_io
        .save_document(
            &recovered.state,
            &recovered.editor,
            EditorSaveDocumentRequest {
                document_session_id: restored_doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid2),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    let after = list_recoverable_drafts_inner(
        &recovered.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: Some(page.resource_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid2),
        },
    )
    .unwrap();
    assert_eq!(after.drafts.len(), 0);
}

// ===========================================================================
// 4. Fail-Closed Revocation Gate: Downgrade to ViewOnly, Full Revocation,
//    Deleted Doc Wipe `.vdraft` Without Decrypting; HTTP 403 TOTP_STEP_UP_REQUIRED
//    Preserves `.vdraft`!
// ===========================================================================
#[tokio::test]
async fn e2e_fail_closed_revocation_downgrade_deleted_doc_and_totp_403_preservation() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "alice_rev",
            "alice_rev@veil.test",
            "AliceRevPw!2026",
            "dev_alice_rev_v3",
            "AliceRevKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_rev",
            "bob_rev@veil.test",
            "BobRevPw!2026",
            "dev_bob_rev_v3",
            "BobRevKs!2026",
        )
        .await;
    // Carol has NO workspace-level role — she only receives a direct per-document share
    // on `doc_restricted.txt` so `revoke_document_access` fully revokes her access & envelopes.
    let carol = h
        .provision_user(
            "carol_rev",
            "carol_rev@veil.test",
            "CarolRevPw!2026",
            "dev_carol_rev_v3",
            "CarolRevKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Revocation Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    h.refresh_step_up(&alice_stack.state, &alice).await;

    // Create 3 documents:
    //  1) `doc_viewonly.txt` (workspace-wrapped -> Bob downgraded to viewer)
    //  2) `doc_restricted.txt` (restricted -> shared with Carol -> revoked via `revoke_document_access`)
    //  3) `doc_deleted.txt` (workspace-wrapped -> deleted by Alice via `delete_workspace_item_inner`)
    let tmp_dir = tempfile::tempdir().unwrap();
    let f1 = tmp_dir.path().join("doc_viewonly.txt");
    let f2 = tmp_dir.path().join("doc_restricted.txt");
    let f3 = tmp_dir.path().join("doc_deleted.txt");
    fs::write(&f1, b"ViewOnly test doc\n").unwrap();
    fs::write(&f2, b"Restricted test doc\n").unwrap();
    fs::write(&f3, b"Deleted test doc\n").unwrap();

    let up_shared = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f1, f3],
    )
    .await
    .unwrap();
    let res_viewonly = up_shared
        .uploaded
        .iter()
        .find(|u| u.filename == "doc_viewonly.txt")
        .unwrap()
        .resource_id
        .clone();
    let res_deleted = up_shared
        .uploaded
        .iter()
        .find(|u| u.filename == "doc_deleted.txt")
        .unwrap()
        .resource_id
        .clone();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_restricted = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
        vec![f2],
    )
    .await
    .unwrap();
    let res_restricted = up_restricted.uploaded[0].resource_id.clone();

    // Alice shares restricted doc with Carol (no workspace role) as `editor`.
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .state
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    // Carol opens `doc_restricted.txt` and autosaves a local encrypted draft.
    let carol_stack = h.build_desktop_stack(&carol.config_dir);
    let carol_sid = h.login_desktop(&carol_stack.state, &carol, true).await;
    let carol_open = carol_stack
        .editor_io
        .open_editable_document(
            &carol_stack.state,
            &carol_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_restricted.clone(),
                passphrase: None,
                device_id: Some(carol.device_id.clone()),
                expected_session_id: Some(carol_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = carol_stack
        .editor
        .apply_edit(
            &carol_stack.state,
            EditorApplyEditRequest {
                document_session_id: carol_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Carol draft for restricted doc\n".to_owned(),
                },
            },
        )
        .unwrap();
    let carol_saved = save_document_draft_inner(
        &carol_stack.state,
        &carol_stack.editor,
        &carol_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: carol_open.document.document_session_id,
            expected_session_id: Some(carol_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(carol_saved.saved);
    drop(carol_stack);

    // Bob opens `doc_viewonly.txt` and `doc_deleted.txt` and autosaves local encrypted drafts.
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    for (res, text) in [
        (&res_viewonly, "Bob draft for viewonly doc\n"),
        (&res_deleted, "Bob draft for deleted doc\n"),
    ] {
        let open = bob_stack
            .editor_io
            .open_editable_document(
                &bob_stack.state,
                &bob_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.to_owned(),
                    resource_id: res.clone(),
                    passphrase: None,
                    device_id: Some(bob.device_id.clone()),
                    expected_session_id: Some(bob_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        let _ = bob_stack
            .editor
            .apply_edit(
                &bob_stack.state,
                EditorApplyEditRequest {
                    document_session_id: open.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: text.to_owned(),
                    },
                },
            )
            .unwrap();
        let saved = save_document_draft_inner(
            &bob_stack.state,
            &bob_stack.editor,
            &bob_stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: open.document.document_session_id,
                expected_session_id: Some(bob_sid),
                editor_kind: None,
                markdown_content: None,
                force: false,
            },
        )
        .await
        .unwrap();
        assert!(saved.saved);
    }
    // Simulate Bob crash / close all sessions.
    drop(bob_stack);

    // --- Subcase B: Alice revokes Carol's access to `doc_restricted.txt` ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let revoke_resp = alice_stack
        .state
        .revoke_document_access(RevokeDocumentAccessRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            recipient_user_id: carol.user_id.clone(),
        })
        .await
        .unwrap();
    assert!(revoke_resp.revoked);
    assert!(!revoke_resp.has_inherited_workspace_role);

    // --- Subcase C: Alice deletes `doc_deleted.txt` from the workspace ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = delete_workspace_item_inner(
        &alice_stack.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.to_owned(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/doc_deleted.txt".to_owned(),
            recursive: false,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();

    // Verify Subcase B (Full Revocation): Carol MUST fail closed & wipe `.vdraft` without opening any editor!
    let carol_stack2 = h.build_desktop_stack(&carol.config_dir);
    let carol_sid2 = h.login_desktop(&carol_stack2.state, &carol, true).await;
    let err_revoked = restore_document_draft_inner(
        &carol_stack2.state,
        &carol_stack2.editor,
        &carol_stack2.editor_io,
        &carol_stack2.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            document_session_id: None,
            device_id: Some(carol.device_id.clone()),
            expected_session_id: Some(carol_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_revoked.ipc_code(), "draft_access_revoked");
    assert_eq!(carol_stack2.editor.active_session_count(), 0);
    assert_eq!(carol_stack2.state.open_document_session_count(), 0);
    assert!(
        !carol_stack2
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&carol.user_id).unwrap(),
                &DeviceId::new(&carol.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_restricted).unwrap(),
            )
            .unwrap(),
        "revoked draft MUST be permanently wiped from disk"
    );

    // Bob comes back online (still editor on workspace, so we test C & D first, then A).
    let bob_stack2 = h.build_desktop_stack(&bob.config_dir);
    let bob_sid2 = h.login_desktop(&bob_stack2.state, &bob, true).await;

    // Verify Subcase C (Deleted Document): MUST wipe `.vdraft` without opening any editor!
    let err_deleted = restore_document_draft_inner(
        &bob_stack2.state,
        &bob_stack2.editor,
        &bob_stack2.editor_io,
        &bob_stack2.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_deleted.clone(),
            document_session_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_deleted.ipc_code(), "draft_access_revoked");
    assert_eq!(bob_stack2.editor.active_session_count(), 0);
    assert_eq!(bob_stack2.state.open_document_session_count(), 0);
    assert!(
        !bob_stack2
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_deleted).unwrap(),
            )
            .unwrap(),
        "deleted document's draft MUST be permanently wiped from disk"
    );

    // --- Subcase D: HTTP 403 `TOTP_STEP_UP_REQUIRED` MUST fail closed AND PRESERVE `.vdraft`! ---
    // Spin up a tiny mock HTTP server that proxies `/v1/auth/*` and `/v1/keys/capability-public-key`
    // to the real server, or simply returns HTTP 403 `TOTP_STEP_UP_REQUIRED` on `/v1/keys/*`!
    let real_server_url = h.server_url.clone();
    let proxy_http = Client::new();
    let totp_gate_router = Router::new().fallback(any(move |req: axum::extract::Request| {
        let real_base = real_server_url.clone();
        let client = proxy_http.clone();
        async move {
            let path = req.uri().path().to_owned();
            if path.starts_with("/v1/keys/exchange/session")
                || path.starts_with("/v1/keys/envelopes/retrieve")
            {
                return (
                    AxumStatusCode::FORBIDDEN,
                    axum::Json(json!({
                        "error": {
                            "code": "TOTP_STEP_UP_REQUIRED",
                            "message": "fresh TOTP step-up required"
                        }
                    })),
                );
            }
            let method = req.method().clone();
            let uri = format!(
                "{real_base}{}",
                req.uri()
                    .path_and_query()
                    .map_or(path.as_str(), |pq| pq.as_str())
            );
            let headers = req.headers().clone();
            let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let mut builder = client.request(method, uri).body(body);
            for (name, value) in &headers {
                if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
                    builder = builder.header(name, value);
                }
            }
            let upstream = builder.send().await.unwrap();
            let status = AxumStatusCode::from_u16(upstream.status().as_u16()).unwrap();
            let json_body: Value = upstream.json().await.unwrap_or_else(|_| json!({}));
            (status, axum::Json(json_body))
        }
    }));
    let totp_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let totp_addr = totp_listener.local_addr().unwrap();
    let _totp_srv = tokio::spawn(async move {
        let _ = axum::serve(totp_listener, totp_gate_router).await;
    });

    let bob_totp_stack =
        h.build_desktop_stack_with_server_url(&bob.config_dir, &format!("http://{totp_addr}"));
    let bob_totp_sid = h.login_desktop(&bob_totp_stack.state, &bob, true).await;
    let err_totp_403 = restore_document_draft_inner(
        &bob_totp_stack.state,
        &bob_totp_stack.editor,
        &bob_totp_stack.editor_io,
        &bob_totp_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_viewonly.clone(),
            document_session_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_totp_sid),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_totp_403,
            DesktopError::Server {
                status: 403,
                ref code,
                ..
            } if code == "TOTP_STEP_UP_REQUIRED"
        ),
        "expected 403 TOTP_STEP_UP_REQUIRED, got {err_totp_403:?}"
    );
    assert!(
        bob_totp_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_viewonly).unwrap(),
            )
            .unwrap(),
        "CRITICAL: HTTP 403 TOTP_STEP_UP_REQUIRED MUST preserve .vdraft on disk!"
    );
    drop(bob_totp_stack);

    // --- Subcase A: Admin downgrades Bob to `viewer` (`ViewOnly`) -> MUST wipe `.vdraft`! ---
    h.assign_workspace_role(&mut admin, ws_id, &bob.user_id, "viewer")
        .await;
    let err_downgraded = restore_document_draft_inner(
        &bob_stack2.state,
        &bob_stack2.editor,
        &bob_stack2.editor_io,
        &bob_stack2.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_viewonly.clone(),
            document_session_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_downgraded.ipc_code(), "draft_access_revoked");
    assert_eq!(bob_stack2.editor.active_session_count(), 0);
    assert_eq!(bob_stack2.state.open_document_session_count(), 0);
    assert!(
        !bob_stack2
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_viewonly).unwrap(),
            )
            .unwrap(),
        "downgraded ViewOnly draft MUST be permanently wiped from disk"
    );
}

// ===========================================================================
// 5. Concurrent Remote Edit (Standard Save + Key-Rotating Save) Sets
//    `live_version_changed = true` Without Silently Overwriting Remote
// ===========================================================================
#[tokio::test]
async fn e2e_concurrent_remote_edit_sets_live_version_changed_true() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "alice_conc",
            "alice_conc@veil.test",
            "AliceConcPw!2026",
            "dev_alice_conc_v3",
            "AliceConcKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_conc",
            "bob_conc@veil.test",
            "BobConcPw!2026",
            "dev_bob_conc_v3",
            "BobConcKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Concurrent Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    h.refresh_step_up(&alice_stack.state, &alice).await;

    let tmp_dir = tempfile::tempdir().unwrap();
    let f_std = tmp_dir.path().join("standard_save.txt");
    let f_rot = tmp_dir.path().join("rotated_save.txt");
    fs::write(&f_std, b"v1 standard\n").unwrap();
    fs::write(&f_rot, b"v1 rotated\n").unwrap();

    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f_std, f_rot],
    )
    .await
    .unwrap();
    let res_std = uploaded
        .uploaded
        .iter()
        .find(|u| u.filename == "standard_save.txt")
        .unwrap()
        .resource_id
        .clone();
    let res_rot = uploaded
        .uploaded
        .iter()
        .find(|u| u.filename == "rotated_save.txt")
        .unwrap()
        .resource_id
        .clone();

    // Alice opens both docs and saves local drafts off v1.
    for (res, draft_txt) in [
        (&res_std, "Alice unsaved draft for standard doc\n"),
        (&res_rot, "Alice unsaved draft for rotated doc\n"),
    ] {
        let open = alice_stack
            .editor_io
            .open_editable_document(
                &alice_stack.state,
                &alice_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.to_owned(),
                    resource_id: res.clone(),
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(alice_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        let _ = alice_stack
            .editor
            .apply_edit(
                &alice_stack.state,
                EditorApplyEditRequest {
                    document_session_id: open.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: draft_txt.to_owned(),
                    },
                },
            )
            .unwrap();
        let saved = save_document_draft_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: open.document.document_session_id,
                expected_session_id: Some(alice_sid),
                editor_kind: None,
                markdown_content: None,
                force: false,
            },
        )
        .await
        .unwrap();
        assert!(saved.saved);
    }
    drop(alice_stack);

    // Bob performs a standard save on `standard_save.txt` AND a key-rotating save on `rotated_save.txt`.
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    for (res, remote_txt, rotate_key) in [
        (&res_std, "Bob remote standard save v2\n", false),
        (&res_rot, "Bob remote key-rotated save v2\n", true),
    ] {
        let open = bob_stack
            .editor_io
            .open_editable_document(
                &bob_stack.state,
                &bob_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.to_owned(),
                    resource_id: res.clone(),
                    passphrase: None,
                    device_id: Some(bob.device_id.clone()),
                    expected_session_id: Some(bob_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        let _ = bob_stack
            .editor
            .apply_edit(
                &bob_stack.state,
                EditorApplyEditRequest {
                    document_session_id: open.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: remote_txt.to_owned(),
                    },
                },
            )
            .unwrap();
        if rotate_key {
            h.refresh_step_up(&bob_stack.state, &bob).await;
        }
        let _ = bob_stack
            .editor_io
            .save_document(
                &bob_stack.state,
                &bob_stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: open.document.document_session_id,
                    passphrase: None,
                    device_id: Some(bob.device_id.clone()),
                    expected_session_id: Some(bob_sid),
                    rotate_key,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: true,
                },
            )
            .await
            .unwrap();
    }

    // Alice returns and restores both drafts -> BOTH MUST set `live_version_changed == true` & `dirty == true`!
    let alice_stack2 = h.build_desktop_stack(&alice.config_dir);
    let alice_sid2 = h.login_desktop(&alice_stack2.state, &alice, true).await;

    let restored_std = restore_document_draft_inner(
        &alice_stack2.state,
        &alice_stack2.editor,
        &alice_stack2.editor_io,
        &alice_stack2.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_std,
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(restored_std.live_version_changed);
    assert!(restored_std.dirty);
    assert_eq!(restored_std.base_blob_version, 1);
    assert_eq!(restored_std.live_document_version, 2);

    let restored_rot = restore_document_draft_inner(
        &alice_stack2.state,
        &alice_stack2.editor,
        &alice_stack2.editor_io,
        &alice_stack2.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_rot,
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(restored_rot.live_version_changed);
    assert!(restored_rot.dirty);
    assert_ne!(
        restored_rot.base_blob_id.as_deref(),
        Some(restored_rot.live_blob_id.as_str())
    );
    assert!(restored_rot.live_key_version > restored_rot.base_key_version);
}

// ===========================================================================
// 6. Lifecycle Hooks: Discard, Single File & Recursive Folder Delete,
//    Bounded Idle-Lock Flush, Logout from Locked & Authenticated (Multi-User),
//    and 7-Day TTL Expiration Pruning
// ===========================================================================
#[tokio::test]
async fn e2e_lifecycle_hooks_logout_locked_delete_folder_idle_lock_discard_and_ttl() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    // Provision Alice and Bob in separate CLI config dirs, then copy BOTH encrypted v3
    // device keystores into a single shared desktop `config_dir` so both share `<shared_cfg>/drafts/`
    // and we can verify Alice's logout wipes ONLY Alice's drafts while leaving Bob's untouched!
    let alice = h
        .provision_user(
            "alice_life",
            "alice_life@veil.test",
            "AliceLifePw!2026",
            "dev_alice_life_v3",
            "AliceLifeKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_life",
            "bob_life@veil.test",
            "BobLifePw!2026",
            "dev_bob_life_v3",
            "BobLifeKs!2026",
        )
        .await;
    let shared_cfg = h.work_dir.path().join("cfg_shared_lifecycle");
    fs::create_dir_all(shared_cfg.join("devices")).unwrap();
    for u in [&alice, &bob] {
        let filename = format!("{}.keystore.json", u.device_id);
        fs::copy(
            u.config_dir.join("devices").join(&filename),
            shared_cfg.join("devices").join(&filename),
        )
        .unwrap();
    }

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Lifecycle Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let stack = h.build_desktop_stack(&shared_cfg);
    let alice_sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    // Create folder `/Archive/2026` and upload files into root and nested folder.
    let _ = create_workspace_folder_inner(
        &stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.to_owned(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Archive/2026".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();

    let tmp_dir = tempfile::tempdir().unwrap();
    let f_discard = tmp_dir.path().join("to_discard.txt");
    let f_single_del = tmp_dir.path().join("single_delete.txt");
    let f_keep = tmp_dir.path().join("keep_me.txt");
    let f_nested_1 = tmp_dir.path().join("nested_a.txt");
    let f_nested_2 = tmp_dir.path().join("nested_b.txt");
    for (p, body) in [
        (&f_discard, b"discard\n".as_slice()),
        (&f_single_del, b"single\n".as_slice()),
        (&f_keep, b"keep\n".as_slice()),
        (&f_nested_1, b"nested1\n".as_slice()),
        (&f_nested_2, b"nested2\n".as_slice()),
    ] {
        fs::write(p, body).unwrap();
    }

    let up_root = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f_discard, f_single_del, f_keep],
    )
    .await
    .unwrap();
    let up_nested = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/Archive/2026".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f_nested_1, f_nested_2],
    )
    .await
    .unwrap();

    let res_discard = up_root
        .uploaded
        .iter()
        .find(|u| u.filename == "to_discard.txt")
        .unwrap()
        .resource_id
        .clone();
    let res_single_del = up_root
        .uploaded
        .iter()
        .find(|u| u.filename == "single_delete.txt")
        .unwrap()
        .resource_id
        .clone();
    let res_keep = up_root
        .uploaded
        .iter()
        .find(|u| u.filename == "keep_me.txt")
        .unwrap()
        .resource_id
        .clone();
    let res_nested_1 = up_nested.uploaded[0].resource_id.clone();
    let res_nested_2 = up_nested.uploaded[1].resource_id.clone();

    // Save drafts for all 4 non-keep docs, and leave `res_keep` dirty in RAM without saving
    // to test bounded pre-lock flush!
    for res in [&res_discard, &res_single_del, &res_nested_1, &res_nested_2] {
        let open = stack
            .editor_io
            .open_editable_document(
                &stack.state,
                &stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.to_owned(),
                    resource_id: res.clone(),
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(alice_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: open.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("draft for {res}\n"),
                    },
                },
            )
            .unwrap();
        let _ = save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: open.document.document_session_id,
                expected_session_id: Some(alice_sid),
                editor_kind: None,
                markdown_content: None,
                force: false,
            },
        )
        .await
        .unwrap();
    }

    // 1. Discard `to_discard.txt` draft -> only that draft deleted.
    let disc = discard_document_draft_inner(
        &stack.state,
        &DiscardDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_discard.clone(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .unwrap();
    assert!(disc.deleted);
    // Second discard is idempotent (`deleted == false`).
    let disc2 = discard_document_draft_inner(
        &stack.state,
        &DiscardDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_discard,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .unwrap();
    assert!(!disc2.deleted);

    // 2. Single file delete (`single_delete.txt`) -> matching `.vdraft` deleted post-commit.
    h.refresh_step_up(&stack.state, &alice).await;
    let _ = delete_workspace_item_inner(
        &stack.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.to_owned(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/single_delete.txt".to_owned(),
            recursive: false,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    assert!(
        !stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_single_del).unwrap(),
            )
            .unwrap()
    );

    // 3. Recursive folder delete (`/Archive`, recursive=true) -> BOTH nested `.vdraft` files deleted!
    h.refresh_step_up(&stack.state, &alice).await;
    let _ = delete_workspace_item_inner(
        &stack.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.to_owned(),
            item_kind: WorkspaceItemKind::Folder,
            target_path: "/Archive".to_owned(),
            recursive: true,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    for nested_res in [&res_nested_1, &res_nested_2] {
        assert!(
            !stack
                .state
                .draft_store()
                .has_draft(
                    &UserId::new(&alice.user_id).unwrap(),
                    &DeviceId::new(&alice.device_id).unwrap(),
                    &WorkspaceId::new(ws_id).unwrap(),
                    &ResourceId::new(nested_res).unwrap(),
                )
                .unwrap(),
            "recursive folder delete MUST delete descendant .vdraft {nested_res}"
        );
    }

    // 4. Open `keep_me.txt`, make it dirty WITHOUT calling `save_document_draft`, and trigger
    //    `lock_session_with_bounded_draft_flush` -> MUST flush dirty draft to disk AND scrub 100% RAM!
    let open_keep = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_keep.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: open_keep.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Pre-lock bounded flush draft!\n".to_owned(),
                },
            },
        )
        .unwrap();

    let lock_resp =
        lock_session_with_bounded_draft_flush(&stack.state, &stack.editor, &stack.lok).await;
    assert_eq!(lock_resp.status, SessionLifecycleStatus::Locked);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert_eq!(stack.editor.active_session_count(), 0);
    assert!(
        stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_keep).unwrap(),
            )
            .unwrap(),
        "bounded idle-lock flush MUST persist dirty draft and keep .vdraft intact on disk"
    );

    // Save a draft for Bob in the SAME shared `config_dir` so we verify Alice's logout
    // from `Locked` state wipes ONLY Alice's drafts and leaves Bob's intact!
    let bob_stack = h.build_desktop_stack(&shared_cfg);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    let bob_open = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_keep.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob draft that MUST survive Alice logout!\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = save_document_draft_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: bob_open.document.document_session_id,
            expected_session_id: Some(bob_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();

    // 5. Alice calls `logout()` directly from `Locked` state!
    let _ = stack.state.logout().await.unwrap();
    assert!(
        !stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_keep).unwrap(),
            )
            .unwrap(),
        "logout from Locked state MUST wipe Alice's drafts"
    );
    assert!(
        bob_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_keep).unwrap(),
            )
            .unwrap(),
        "Alice's logout MUST NOT delete Bob's drafts"
    );

    // 6. TTL expiration pruning: advance clock > 7 days and re-login Bob -> `list_recoverable_drafts`
    //    prunes expired drafts first!
    h.clock.advance_secs(8 * 24 * 60 * 60);
    let bob_stack_ttl = h.build_desktop_stack(&shared_cfg);
    let bob_sid_ttl = h.login_desktop(&bob_stack_ttl.state, &bob, true).await;
    let ttl_list = list_recoverable_drafts_inner(
        &bob_stack_ttl.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid_ttl),
        },
    )
    .unwrap();
    assert_eq!(ttl_list.pruned_expired_count, 1);
    assert_eq!(ttl_list.drafts.len(), 0);
}

// ===========================================================================
// 7. Security Guards: `expected_session_id` Mismatch, Display-Protection Loss,
//    Watermark Fail-Closed Latch, and v3 / v2 / v1 Keypair Round-Trips
// ===========================================================================
#[tokio::test]
async fn e2e_security_guards_expected_session_id_display_protection_and_v3_v2_v1_keypairs() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_sec",
            "alice_sec@veil.test",
            "AliceSecPw!2026",
            "dev_alice_sec_v3",
            "AliceSecKs!2026",
        )
        .await;

    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "Security Guard Workspace")
        .await;
    let ws_id = ws_id_owned.as_str();

    let stack = h.build_desktop_stack(&alice.config_dir);

    // Attach injectable DisplayProtectionManager (starts protected!).
    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let display_protection = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "windows".to_owned(),
            },
            mock_protector.clone(),
        )
        .unwrap(),
    );
    display_protection
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();
    stack
        .state
        .attach_display_protection(Arc::clone(&display_protection));

    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    let tmp_dir = tempfile::tempdir().unwrap();
    let f = tmp_dir.path().join("guarded.txt");
    fs::write(&f, b"Initial guarded text\n").unwrap();
    let uploaded = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![f],
    )
    .await
    .unwrap();
    let res_id = uploaded.uploaded[0].resource_id.clone();

    let open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = open.document.document_session_id;
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Guarded unsaved edit\n".to_owned(),
                },
            },
        )
        .unwrap();

    // 1. Mismatched `expected_session_id` MUST abort all 4 IPC commands with `SessionLocked`!
    let wrong_sid = Uuid::new_v4();
    assert!(matches!(
        save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: doc_id,
                expected_session_id: Some(wrong_sid),
                editor_kind: None,
                markdown_content: None,
                force: false,
            },
        )
        .await,
        Err(DesktopError::SessionLocked(_))
    ));
    assert!(matches!(
        list_recoverable_drafts_inner(
            &stack.state,
            &ListRecoverableDraftsRequest {
                workspace_id: Some(ws_id.to_owned()),
                resource_id: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(wrong_sid),
            },
        ),
        Err(DesktopError::SessionLocked(_))
    ));
    assert!(matches!(
        restore_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.editor_io,
            &stack.lok,
            &NoopLokEventSink,
            RestoreDocumentDraftRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                document_session_id: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(wrong_sid),
                target_editor: None,
            },
        )
        .await,
        Err(DesktopError::SessionLocked(_))
    ));
    assert!(matches!(
        discard_document_draft_inner(
            &stack.state,
            &DiscardDocumentDraftRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(wrong_sid),
            },
        ),
        Err(DesktopError::SessionLocked(_))
    ));

    // Persist a valid draft while compliant so we can verify display-protection loss preserves it.
    let saved = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved.saved);

    // 2. Watermark tamper fail-closed latch MUST immediately block `save_document_draft`!
    let _ = report_watermark_fail_closed_inner(
        &stack.state,
        &stack.state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc_id,
            reason: "dom_mutation_detected".to_owned(),
        },
    );
    assert!(matches!(
        save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                editor_kind: None,
                markdown_content: None,
                force: true,
            },
        )
        .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // 3. Display-protection loss MUST immediately refuse all 4 commands with
    //    `SecurityPolicyViolation` AND preserve the valid `.vdraft` on disk!
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(matches!(
        display_protection.verify_synthetic_query("main", "win32", "periodic_audit"),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    assert!(matches!(
        save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                editor_kind: None,
                markdown_content: None,
                force: true,
            },
        )
        .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        list_recoverable_drafts_inner(
            &stack.state,
            &ListRecoverableDraftsRequest {
                workspace_id: Some(ws_id.to_owned()),
                resource_id: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        restore_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.editor_io,
            &stack.lok,
            &NoopLokEventSink,
            RestoreDocumentDraftRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                document_session_id: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                target_editor: None,
            },
        )
        .await,
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert!(matches!(
        discard_document_draft_inner(
            &stack.state,
            &DiscardDocumentDraftRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
            },
        ),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));

    // Draft file MUST still exist on disk (not destroyed by display-protection lockout).
    assert!(
        stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_id).unwrap(),
            )
            .unwrap()
    );

    // 4. Verify all 3 `UnlockedDeviceKeypair` variants (v3 HybridSigned, v2 Hybrid, v1 Classical)
    //    seal and open cleanly through `DesktopAppState::draft_store()`.
    let reg = PurgeRegistry::new();
    let uid = UserId::new("usr_keypair_variants").unwrap();
    let ws = WorkspaceId::new("ws_keypair_variants").unwrap();
    let res = ResourceId::new("doc_keypair_variants").unwrap();
    let pt = SecretBuffer::with_policy(b"Keypair parity draft bytes", MemoryLockPolicy::BestEffort)
        .unwrap();
    let meta = DraftMetadata::for_plaintext(
        "/Notes/Keypair.txt".to_owned(),
        "Keypair.txt".to_owned(),
        DraftEditorKind::Basic,
        Some("blob_01".to_owned()),
        1,
        1,
        h.clock.now(),
        &pt,
    )
    .unwrap();

    let mut packed_v3 = SecretBuffer::zeroed(
        PACKED_V3_KEYSTORE_PLAINTEXT_LEN,
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();
    for (idx, byte) in packed_v3.as_mut_slice().iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        {
            *byte = ((idx * 37) ^ 0x5A) as u8;
        }
    }
    let v3_kp = UnlockedDeviceKeypair::HybridSigned(Box::new(
        HybridSignedDeviceKeypair::from_packed_secret_buffer(packed_v3).unwrap(),
    ));
    let v2_kp = UnlockedDeviceKeypair::Hybrid(Box::new(
        HybridClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap(),
    ));
    let v1_kp = UnlockedDeviceKeypair::Classical(
        ClientKeyPair::generate(MemoryLockPolicy::BestEffort).unwrap(),
    );

    for (dev_label, kp, expected_kem) in [
        (
            "dev_v3_hybrid_signed",
            v3_kp,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        ),
        (
            "dev_v2_hybrid",
            v2_kp,
            KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        ),
        (
            "dev_v1_classical",
            v1_kp,
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm,
        ),
    ] {
        let dev = DeviceId::new(dev_label).unwrap();
        let hdr = stack
            .state
            .draft_store()
            .put_draft_with_keypair(
                &uid,
                &dev,
                &ws,
                &res,
                &kp,
                &meta,
                &pt,
                CipherSuite::Aes256Gcm,
                &reg,
            )
            .unwrap();
        assert_eq!(hdr.kem_algorithm, expected_kem);
        assert!(
            stack
                .state
                .draft_store()
                .has_draft(&uid, &dev, &ws, &res)
                .unwrap()
        );
        let opened = stack
            .state
            .draft_store()
            .load_and_open_draft(&uid, &dev, &ws, &res, &kp, &reg)
            .unwrap()
            .expect("draft should open");
        assert_eq!(
            opened.plaintext.try_as_slice().unwrap(),
            b"Keypair parity draft bytes"
        );
    }
    let _ = reg.on_file_close();
}

// ===========================================================================
// 8. Regression (Findings 1 & 9): Fail-Closed Manifest 503 on Deleted
//    Restricted Doc with Orphaned Blob + ViewOnly In-Place Revocation Wipe
// ===========================================================================
#[tokio::test]
async fn e2e_regression_manifest_503_fail_closed_and_viewonly_inplace_revocation_wipe() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m1_f1",
            "alice_m1_f1@veil.test",
            "AliceF1Pw!2026",
            "dev_alice_f1_v3",
            "AliceF1Ks!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_m1_f1",
            "bob_m1_f1@veil.test",
            "BobF1Pw!2026",
            "dev_bob_f1_v3",
            "BobF1Ks!2026",
        )
        .await;

    let ws_id_owned = h.create_workspace(&mut admin, &alice, "ws-f1-f9").await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;

    let restricted_file = h.work_dir.path().join("restricted_deleted.txt");
    fs::write(&restricted_file, "Initial restricted content\n").unwrap();
    let downgrade_file = h.work_dir.path().join("downgrade_inplace.txt");
    fs::write(&downgrade_file, "Initial downgrade content\n").unwrap();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_restricted = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
        vec![restricted_file],
    )
    .await
    .unwrap();
    let res_restricted = up_restricted.uploaded[0].resource_id.clone();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .state
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_downgrade = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![downgrade_file],
    )
    .await
    .unwrap();
    let res_downgrade = up_downgrade.uploaded[0].resource_id.clone();

    // Bob edits BOTH documents and autosaves local encrypted drafts.
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    let bob_open_r = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_restricted.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let restricted_blob_id = bob_open_r.document.opaque_blob_id.clone();
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_open_r.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "RESTRICTED_DELETED_SECRET_CANARY\n".to_owned(),
                },
            },
        )
        .unwrap();
    let saved_r = save_document_draft_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: bob_open_r.document.document_session_id,
            expected_session_id: Some(bob_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved_r.saved);

    let bob_open_d = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_downgrade.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_open_d.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "BOB_DOWNGRADE_DRAFT_CANARY\n".to_owned(),
                },
            },
        )
        .unwrap();
    let saved_d = save_document_draft_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: bob_open_d.document.document_session_id,
            expected_session_id: Some(bob_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved_d.saved);

    // Snapshot the encrypted blob on blind storage so we can leave it orphaned after Alice deletes
    // `/restricted_deleted.txt` from the workspace manifest (simulating best-effort blob delete lag).
    let mut orphaned_blob_path: Option<PathBuf> = None;
    let mut orphaned_blob_bytes: Option<Vec<u8>> = None;
    let mut stack_dirs = vec![h.sync_root.path().to_path_buf()];
    while let Some(dir) = stack_dirs.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack_dirs.push(path);
                } else if entry
                    .file_name()
                    .to_string_lossy()
                    .contains(&restricted_blob_id)
                {
                    orphaned_blob_bytes = Some(fs::read(&path).unwrap());
                    orphaned_blob_path = Some(path);
                }
            }
        }
    }
    let orphaned_path = orphaned_blob_path.expect("restricted blob should exist in sync_root");
    let orphaned_bytes = orphaned_blob_bytes.expect("restricted blob bytes");

    // Alice deletes `/restricted_deleted.txt`, then we restore the orphaned blob file on disk.
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = delete_workspace_item_inner(
        &alice_stack.state,
        DeleteWorkspaceItemRequest {
            workspace_id: ws_id.to_owned(),
            item_kind: WorkspaceItemKind::File,
            target_path: "/restricted_deleted.txt".to_owned(),
            recursive: false,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();
    fs::write(&orphaned_path, &orphaned_bytes).unwrap();

    // Spawn a selective HTTP proxy returning 503 ONLY for `/v1/keys/*` calls referencing
    // `res_workspace_manifest`, forwarding everything else verbatim to `h.server_url`.
    let upstream_url = h.server_url.clone();
    let manifest_503_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_proxy = Arc::clone(&manifest_503_hits);
    let proxy_client = Client::new();
    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream = upstream_url.clone();
        let hits = Arc::clone(&hits_for_proxy);
        let client = proxy_client.clone();
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
            let headers = req.headers().clone();
            let body_bytes: Bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap_or_default();
            if path_and_query.contains("/v1/keys/")
                && (path_and_query.contains("res_workspace_manifest")
                    || std::str::from_utf8(&body_bytes)
                        .is_ok_and(|s| s.contains("res_workspace_manifest")))
            {
                hits.fetch_add(1, Ordering::SeqCst);
                return (
                    AxumStatusCode::SERVICE_UNAVAILABLE,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"code":"SERVICE_UNAVAILABLE","message":"manifest service temporarily unavailable"}"#,
                )
                    .into_response();
            }
            let target = format!("{upstream}{path_and_query}");
            let mut out_req = client.request(method, target);
            for (name, val) in &headers {
                if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
                    out_req = out_req.header(name, val);
                }
            }
            let upstream_resp = out_req.body(body_bytes).send().await.unwrap();
            let status = AxumStatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
            let resp_headers = upstream_resp.headers().clone();
            let resp_body = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (name, val) in &resp_headers {
                if name != axum::http::header::TRANSFER_ENCODING
                    && name != axum::http::header::CONTENT_LENGTH
                {
                    builder = builder.header(name, val);
                }
            }
            builder.body(axum::body::Body::from(resp_body)).unwrap()
        }
    }));
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });
    let proxy_url = format!("http://{proxy_addr}");

    // Finding 1: Through the manifest-503 proxy, restore MUST FAIL CLOSED (never decrypting the
    // deleted restricted document!) AND MUST preserve `.vdraft` on disk.
    let bob_proxy_stack = h.build_desktop_stack_with_server_url(&bob.config_dir, &proxy_url);
    let bob_proxy_sid = h.login_desktop(&bob_proxy_stack.state, &bob, true).await;
    let proxy_res = restore_document_draft_inner(
        &bob_proxy_stack.state,
        &bob_proxy_stack.editor,
        &bob_proxy_stack.editor_io,
        &bob_proxy_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            document_session_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_proxy_sid),
            target_editor: None,
        },
    )
    .await;
    assert!(
        matches!(proxy_res, Err(DesktopError::Server { status: 503, .. })),
        "manifest 503 must fail closed, got: {proxy_res:?}"
    );
    assert!(
        manifest_503_hits.load(Ordering::SeqCst) >= 1,
        "proxy should have intercepted at least one manifest request"
    );
    assert!(
        bob_proxy_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_restricted).unwrap(),
            )
            .unwrap(),
        "transient manifest 503 must preserve .vdraft without wiping"
    );
    assert_eq!(
        bob_proxy_stack.editor.probe_health().active_editor_sessions,
        0
    );

    // Control: Direct server confirms deletion via healthy manifest -> wipes `.vdraft`!
    let direct_res = restore_document_draft_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_restricted.clone(),
            document_session_id: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
            target_editor: None,
        },
    )
    .await;
    assert!(
        matches!(
            direct_res,
            Err(DesktopError::DraftAccessRevoked { ref reason }) if reason == "deleted"
        ),
        "expected deleted revocation on direct server, got: {direct_res:?}"
    );
    assert!(
        !bob_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_restricted).unwrap(),
            )
            .unwrap()
    );

    // Finding 9: Downgrade Bob to `viewer`, open a `ViewOnly` document session, and invoke
    // in-place `restore_document_draft(document_session_id: Some(view_id))`.
    // Must wipe `.vdraft`, close `view_id`, and return `DraftAccessRevoked("downgraded_view_only")`!
    h.assign_workspace_role(&mut admin, ws_id, &bob.user_id, "viewer")
        .await;
    let bob_view_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_view_sid = h.login_desktop(&bob_view_stack.state, &bob, true).await;
    let view_doc = bob_view_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_downgrade.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let view_doc_id = view_doc.document_session_id;
    assert_eq!(
        view_doc.access_mode,
        veil_cli::CapabilityAccessMode::ViewOnly
    );

    let view_restore_res = restore_document_draft_inner(
        &bob_view_stack.state,
        &bob_view_stack.editor,
        &bob_view_stack.editor_io,
        &bob_view_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_downgrade.clone(),
            document_session_id: Some(view_doc_id),
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_view_sid),
            target_editor: None,
        },
    )
    .await;
    assert!(
        matches!(
            view_restore_res,
            Err(DesktopError::DraftAccessRevoked { ref reason })
                if reason == "downgraded_view_only" || reason == "revoked"
        ),
        "ViewOnly in-place restore must return DraftAccessRevoked, got: {view_restore_res:?}"
    );
    assert_eq!(
        view_restore_res.unwrap_err().ipc_code(),
        "draft_access_revoked"
    );
    assert!(
        !bob_view_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&bob.user_id).unwrap(),
                &DeviceId::new(&bob.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_downgrade).unwrap(),
            )
            .unwrap(),
        "ViewOnly in-place restore must wipe .vdraft from disk"
    );
    assert!(
        bob_view_stack
            .state
            .document_session_summary(view_doc_id)
            .is_err(),
        "ViewOnly session must be closed on downgrade revocation"
    );
}

// ===========================================================================
// 9. Regression (Findings 3, 5 & 12): LOK In-Place Restore After Watermark
//    TTL Expiry Refreshes Cleanly + Mid-Load Display-Protection Trip Purges
//    In-Place LOK Worker & Session Unconditionally
// ===========================================================================
struct TripDisplayProtectionOnEventSink {
    protector: Arc<MockDisplayCaptureProtector>,
    dp_mgr: Arc<DisplayProtectionManager>,
    tripped: AtomicBool,
}

impl LokEventSink for TripDisplayProtectionOnEventSink {
    fn emit_event(&self, _event_name: &'static str, _payload: Value) {
        if !self.tripped.swap(true, Ordering::SeqCst) {
            self.protector
                .queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
            let _ = self
                .dp_mgr
                .verify_synthetic_query("main", "win32", "mid_restore_trip");
        }
    }
}

#[tokio::test]
async fn e2e_regression_inplace_dp_trip_purge_and_lok_watermark_ttl_refresh() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m1_f3_f5",
            "alice_m1_f3_f5@veil.test",
            "AliceF3F5Pw!2026",
            "dev_alice_f3_f5_v3",
            "AliceF3F5Ks!2026",
        )
        .await;

    let ws_id_owned = h.create_workspace(&mut admin, &alice, "ws-f3-f5").await;
    let ws_id = ws_id_owned.as_str();
    h.enforce_workspace_watermark(ws_id, &alice.user_id).await;

    let stack = h.build_desktop_stack(&alice.config_dir);
    // Attach short-TTL WatermarkState (25ms) to exercise Finding 5 deterministically!
    stack
        .state
        .attach_watermark_state(Arc::new(WatermarkState::with_cache_ttl(
            Duration::from_millis(25),
        )));

    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    let created = create_office_document_inner(
        &stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/Executive".to_owned(),
            title: "SecretBoardRoadmap".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let res_id = created.resource_id;

    let lok_opened = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(res_id.clone()),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let lok_doc_id = lok_opened.document.document_session_id;
    assert!(lok_opened.document.watermark_required);

    // Edit in LOK and save encrypted `.vdraft`.
    let _ = stack
        .lok
        .post_key(
            &stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: lok_doc_id,
                expected_session_id: Some(sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'X'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    let saved = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: lok_doc_id,
            expected_session_id: Some(sid),
            editor_kind: Some(DraftEditorKind::RichOffice),
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved.saved);

    // Finding 5: Wait past the 25ms watermark cache TTL, then invoke in-place LOK restore.
    // Must refresh watermark BEFORE reload and succeed cleanly WITHOUT killing the worker!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let restored = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: Some(lok_doc_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            target_editor: None,
        },
    )
    .await
    .expect("in-place LOK restore after watermark TTL expiry must refresh and succeed");
    assert!(restored.dirty);
    assert!(restored.lok_session.is_some());
    assert!(stack.lok.is_document_active(lok_doc_id));

    // Finding 12: Verify RestoreDocumentDraftResponseDto Debug redacts filename and virtual_path!
    let restored_dbg = format!("{restored:?}");
    assert!(!restored_dbg.contains("SecretBoardRoadmap"));
    assert!(!restored_dbg.contains("/Executive"));
    assert!(restored_dbg.contains("[REDACTED]"));

    // Finding 3: Attach MockDisplayCaptureProtector (Protected), and trip it mid-reload via
    // `TripDisplayProtectionOnEventSink`. Restore MUST fail with `SecurityPolicyViolation` AND
    // unconditionally kill/close the active LOK worker and document session!
    let protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let dp_mgr = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                host_platform: "windows".to_owned(),
            },
            protector.clone(),
        )
        .unwrap(),
    );
    dp_mgr
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();
    stack.state.attach_display_protection(Arc::clone(&dp_mgr));

    let trip_sink = TripDisplayProtectionOnEventSink {
        protector: Arc::clone(&protector),
        dp_mgr: Arc::clone(&dp_mgr),
        tripped: AtomicBool::new(false),
    };
    let tripped_res = restore_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.editor_io,
        &stack.lok,
        &trip_sink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: Some(lok_doc_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            target_editor: None,
        },
    )
    .await;
    assert!(
        trip_sink.tripped.load(Ordering::SeqCst),
        "sink should have tripped display protection during in-place reload"
    );
    assert!(
        matches!(tripped_res, Err(DesktopError::SecurityPolicyViolation(_))),
        "mid-load display protection trip must fail with SecurityPolicyViolation, got: {tripped_res:?}"
    );
    assert!(
        !stack.lok.is_document_active(lok_doc_id),
        "in-place LOK worker MUST be killed on post-load display-protection abort"
    );
    assert!(
        !stack.editor.is_session_open(lok_doc_id),
        "editor session MUST be closed on post-load display-protection abort"
    );
    assert!(
        stack.state.document_session_summary(lok_doc_id).is_err(),
        "document session MUST be closed on post-load display-protection abort"
    );
}

// ===========================================================================
// 10. Regression (Findings 4 & 11): Cross-Device `device_id` Spoofing Blocked
//     + Multi-Session Dedup Invalidates Sibling Sessions
// ===========================================================================
#[tokio::test]
async fn e2e_regression_cross_device_spoofing_and_multi_session_dedup() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m1_f4_f11",
            "alice_m1_f4_f11@veil.test",
            "AliceF4Pw!2026",
            "dev_alice_f4_one",
            "AliceF4Pass1!2026",
        )
        .await;

    // Enroll a second device (`dev_alice_f4_two`) for Alice in the SAME config_dir.
    // Log in fresh via CLI first so the CLI session is not DPoP-bound to `dev_alice_f4_one`.
    let dev2_id = "dev_alice_f4_two";
    let dev2_pass = "AliceF4Pass2!2026";
    h.advance_totp_window();
    let login2_code = h.generate_totp_code(&alice.totp_secret);
    let mut login2_in =
        ScriptedSecretInput::from_stdin_lines([alice.password.clone(), login2_code]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "login",
                "--email",
                &alice.email,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login2_in,
        )
        .await;
    h.advance_totp_window();
    let dev2_code = h.generate_totp_code(&alice.totp_secret);
    let mut dev2_in = ScriptedSecretInput::from_stdin_lines([dev2_pass.to_owned(), dev2_code]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                dev2_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut dev2_in,
        )
        .await;

    let dev2_user = ProvisionedUser {
        user_id: alice.user_id.clone(),
        email: alice.email.clone(),
        password: alice.password.clone(),
        device_id: dev2_id.to_owned(),
        totp_secret: alice.totp_secret.clone(),
        passphrase: dev2_pass.to_owned(),
        config_dir: alice.config_dir.clone(),
    };

    let ws_id_owned = h
        .create_workspace(&mut admin, &dev2_user, "ws-f4-f11")
        .await;
    let ws_id = ws_id_owned.as_str();

    // Upload a shared document using dev2 so dev2 has full access and saves a `.vdraft`.
    let dev2_stack = h.build_desktop_stack(&alice.config_dir);
    let dev2_sid = h.login_desktop(&dev2_stack.state, &dev2_user, true).await;
    h.refresh_step_up(&dev2_stack.state, &dev2_user).await;

    let notes_file = h.work_dir.path().join("multi_dev_notes.txt");
    fs::write(&notes_file, "Initial notes\n").unwrap();
    let uploaded = upload_workspace_files_from_paths_inner(
        &dev2_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(dev2_id.to_owned()),
            expected_session_id: Some(dev2_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![notes_file],
    )
    .await
    .unwrap();
    let res_id = uploaded.uploaded[0].resource_id.clone();

    let open_dev2 = dev2_stack
        .editor_io
        .open_editable_document(
            &dev2_stack.state,
            &dev2_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(dev2_id.to_owned()),
                expected_session_id: Some(dev2_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = dev2_stack
        .editor
        .apply_edit(
            &dev2_stack.state,
            EditorApplyEditRequest {
                document_session_id: open_dev2.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "DEV2_PRIVATE_DRAFT_CONTENT\n".to_owned(),
                },
            },
        )
        .unwrap();
    let dev2_saved = save_document_draft_inner(
        &dev2_stack.state,
        &dev2_stack.editor,
        &dev2_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: open_dev2.document.document_session_id,
            expected_session_id: Some(dev2_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(dev2_saved.saved);

    // Finding 4: On a fresh stack logged in and unlocked ONLY on `dev_alice_f4_one`, attempting
    // to list or discard `dev_alice_f4_two`'s drafts MUST be rejected, preserving dev2's `.vdraft`!
    let dev1_stack = h.build_desktop_stack(&alice.config_dir);
    let dev1_sid = h.login_desktop(&dev1_stack.state, &alice, true).await;

    let spoof_list = list_recoverable_drafts_inner(
        &dev1_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.to_owned()),
            resource_id: Some(res_id.clone()),
            device_id: Some(dev2_id.to_owned()),
            expected_session_id: Some(dev1_sid),
        },
    );
    assert!(
        spoof_list.is_err(),
        "active dev_1 must NOT list dev_2's drafts, got: {spoof_list:?}"
    );

    let spoof_discard = discard_document_draft_inner(
        &dev1_stack.state,
        &DiscardDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            device_id: Some(dev2_id.to_owned()),
            expected_session_id: Some(dev1_sid),
        },
    );
    assert!(
        spoof_discard.is_err(),
        "active dev_1 must NOT discard dev_2's drafts, got: {spoof_discard:?}"
    );
    assert!(
        dev2_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(dev2_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_id).unwrap(),
            )
            .unwrap(),
        "dev_2's draft MUST remain preserved after rejected spoof attempt from dev_1"
    );

    // Finding 11: Multi-session deduplication — open two sessions A & B on the same (ws, res):
    // A saves -> B saves -> A saves again -> A MUST write (`saved == true`, not falsely skipped)!
    let open_a = dev1_stack
        .editor_io
        .open_editable_document(
            &dev1_stack.state,
            &dev1_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(dev1_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_a = open_a.document.document_session_id;
    let open_b = dev1_stack
        .editor_io
        .open_editable_document(
            &dev1_stack.state,
            &dev1_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(dev1_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_b = open_b.document.document_session_id;
    assert_ne!(doc_a, doc_b);

    let _ = dev1_stack
        .editor
        .apply_edit(
            &dev1_stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_a,
                operation: EditorEditOperation::ReplaceText {
                    text: "SESSION_A_BYTES\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = dev1_stack
        .editor
        .apply_edit(
            &dev1_stack.state,
            EditorApplyEditRequest {
                document_session_id: doc_b,
                operation: EditorEditOperation::ReplaceText {
                    text: "SESSION_B_BYTES\n".to_owned(),
                },
            },
        )
        .unwrap();

    let sa1 = save_document_draft_inner(
        &dev1_stack.state,
        &dev1_stack.editor,
        &dev1_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_a,
            expected_session_id: Some(dev1_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(sa1.saved);

    let sb1 = save_document_draft_inner(
        &dev1_stack.state,
        &dev1_stack.editor,
        &dev1_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_b,
            expected_session_id: Some(dev1_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(sb1.saved);

    let sa2 = save_document_draft_inner(
        &dev1_stack.state,
        &dev1_stack.editor,
        &dev1_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: doc_a,
            expected_session_id: Some(dev1_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(
        sa2.saved && !sa2.skipped_unchanged,
        "session A MUST re-persist after sibling session B overwrote disk .vdraft"
    );
}

// ===========================================================================
// 11. Regression (Findings 6, 7, 8 & 10): Editor/Format Mismatch, Cross-Editor
//     In-Place Split-Brain, Clean Markdown Sync, Validation Ordering, and
//     Diverged In-Place Restore Transition (Basic & LOK)
// ===========================================================================
#[tokio::test]
async fn e2e_regression_editor_mismatch_wiki_clean_sync_and_diverged_inplace_restore() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m1_f6_f10",
            "alice_m1_f6_f10@veil.test",
            "AliceF6Pw!2026",
            "dev_alice_f6_v3",
            "AliceF6Ks!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_m1_f6_f10",
            "bob_m1_f6_f10@veil.test",
            "BobF6Pw!2026",
            "dev_bob_f6_v3",
            "BobF6Ks!2026",
        )
        .await;

    let ws_id_owned = h.create_workspace(&mut admin, &alice, "ws-f6-f10").await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;

    // -----------------------------------------------------------------------
    // Findings 7 & 8: Clean Markdown Wiki unchanged sync + rejected editor_kind
    // -----------------------------------------------------------------------
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_created = wiki_create_page_inner(
        &alice_stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.to_owned(),
            virtual_path: "/Runbook.md".to_owned(),
            initial_content: SecretText::new("# Clean Original\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let md_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: wiki_created.resource_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let md_doc_id = md_open.document.document_session_id;
    let original_md = match &md_open.buffer.content {
        EditableDocumentContent::Markdown { text } => text.clone(),
        other => panic!("expected Markdown buffer, got {other:?}"),
    };
    assert!(!md_open.buffer.dirty);

    // Finding 8: Passing unchanged `markdown_content` with `force: false` MUST keep `dirty == false`
    // and skip writing a redundant `.vdraft`!
    let unchanged_tick = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: md_doc_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new(original_md.clone())),
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!unchanged_tick.saved);
    assert!(unchanged_tick.skipped_unchanged);
    assert!(
        !alice_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&wiki_created.resource_id).unwrap(),
            )
            .unwrap()
    );
    let md_buf_after_noop = alice_stack
        .editor
        .get_buffer(&alice_stack.state, md_doc_id)
        .unwrap();
    assert!(!md_buf_after_noop.dirty);

    // Finding 7: Mismatched `editor_kind: Some(Basic)` with `markdown_content` MUST fail with
    // `InvalidInput` AND leave the live Markdown buffer & AST completely unmodified (`dirty == false`)!
    let mismatch_save = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: md_doc_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: Some(SecretText::new("# CORRUPTED_BY_REJECTED_CALL\n".to_owned())),
            force: false,
        },
    )
    .await;
    assert!(matches!(mismatch_save, Err(DesktopError::InvalidInput(_))));
    let md_buf_after_reject = alice_stack
        .editor
        .get_buffer(&alice_stack.state, md_doc_id)
        .unwrap();
    assert!(!md_buf_after_reject.dirty);
    assert_eq!(
        md_buf_after_reject.content,
        EditableDocumentContent::Markdown {
            text: original_md.clone()
        }
    );
    let parsed_ast = wiki_parse_active_document_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: md_doc_id,
            expected_session_id: Some(alice_sid),
        },
    )
    .unwrap();
    let ast_json = serde_json::to_string(&parsed_ast).unwrap();
    assert!(!ast_json.contains("CORRUPTED_BY_REJECTED_CALL"));

    // -----------------------------------------------------------------------
    // Finding 6: `target_editor` format mismatch & cross-editor in-place switch
    // -----------------------------------------------------------------------
    let txt_path = h.work_dir.path().join("format_check.txt");
    fs::write(&txt_path, "Plain text v1\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let txt_up = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_path],
    )
    .await
    .unwrap();
    let txt_res_id = txt_up.uploaded[0].resource_id.clone();

    let txt_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: txt_res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let txt_doc_id = txt_open.document.document_session_id;
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: txt_doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "ALICE_DRAFT_WINS\n".to_owned(),
                },
            },
        )
        .unwrap();
    let txt_draft = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: txt_doc_id,
            expected_session_id: Some(alice_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(txt_draft.saved);

    // `.txt` restored with `target_editor: MarkdownWiki` MUST be rejected fail-closed!
    let bad_txt_target = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: txt_res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: Some(DraftEditorKind::MarkdownWiki),
        },
    )
    .await;
    assert!(matches!(bad_txt_target, Err(DesktopError::InvalidInput(_))));

    // Create a `.docx` to test cross-editor in-place rejection (Basic -> RichOffice AND LOK -> Basic).
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "DualEditorCheck".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let docx_res_id = docx_created.resource_id;

    let basic_docx = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: docx_res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let basic_docx_id = basic_docx.document.document_session_id;
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: basic_docx_id,
                operation: EditorEditOperation::SetDocxParagraphs {
                    paragraphs: vec!["Basic DOCX draft paragraph".to_owned()],
                },
            },
        )
        .unwrap();
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: basic_docx_id,
            expected_session_id: Some(alice_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();

    // Basic -> RichOffice in-place MUST be rejected with zero dual ownership!
    let basic_to_lok = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: docx_res_id.clone(),
            document_session_id: Some(basic_docx_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: Some(DraftEditorKind::RichOffice),
        },
    )
    .await;
    assert!(matches!(basic_to_lok, Err(DesktopError::InvalidInput(_))));
    assert!(alice_stack.editor.is_session_open(basic_docx_id));
    assert!(!alice_stack.lok.is_document_active(basic_docx_id));
    let _ = alice_stack.editor.close_session(basic_docx_id);
    let _ = alice_stack.state.close_document_session(basic_docx_id);

    // LOK -> Basic in-place MUST be rejected with zero dual ownership!
    let lok_docx = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(docx_res_id.clone()),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let lok_docx_id = lok_docx.document.document_session_id;
    let lok_to_basic = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: docx_res_id.clone(),
            document_session_id: Some(lok_docx_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: Some(DraftEditorKind::Basic),
        },
    )
    .await;
    assert!(matches!(lok_to_basic, Err(DesktopError::InvalidInput(_))));
    assert!(alice_stack.lok.is_document_active(lok_docx_id));
    assert!(!alice_stack.editor.is_session_open(lok_docx_id));

    // Save a LOK draft on `lok_docx_id` before Bob performs concurrent key-rotating edits.
    let _ = alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: lok_docx_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'Z'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    let lok_draft = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: lok_docx_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::RichOffice),
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(lok_draft.saved);

    // -----------------------------------------------------------------------
    // Finding 10: Concurrent remote key-rotating edit by Bob on BOTH `.txt`
    // and `.docx`, followed by Alice's in-place restore + explicit Save!
    // -----------------------------------------------------------------------
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    // Bob edits `.txt` and saves with key rotation (v1/key_v1 -> v2/key_v2).
    let bob_txt = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: txt_res_id.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_txt.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "BOB_REMOTE_KEY_ROTATED_V2\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_txt_saved = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_txt.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_txt_saved.document_version, 2);
    assert_eq!(bob_txt_saved.key_version, 2);

    // Bob edits `.docx` and saves with key rotation (v1/key_v1 -> v2/key_v2).
    let bob_docx = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: docx_res_id.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_docx.document.document_session_id,
                operation: EditorEditOperation::SetDocxParagraphs {
                    paragraphs: vec!["Bob remote rotated docx v2".to_owned()],
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_docx_saved = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_docx.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_docx_saved.document_version, 2);
    assert_eq!(bob_docx_saved.key_version, 2);

    // Alice restores `.txt` in-place -> MUST transition cleanly to live v2/key_v2 session!
    let alice_txt_restored = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: txt_res_id.clone(),
            document_session_id: Some(txt_doc_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(alice_txt_restored.live_version_changed);
    assert!(alice_txt_restored.dirty);
    assert_eq!(alice_txt_restored.document.document_version, 2);
    assert_eq!(
        alice_txt_restored.document.document_version,
        alice_txt_restored.live_document_version
    );
    assert_eq!(alice_txt_restored.document.key_version, 2);
    assert_eq!(
        alice_txt_restored.document.opaque_blob_id,
        alice_txt_restored.live_blob_id
    );
    assert_ne!(alice_txt_restored.document.document_session_id, txt_doc_id);
    assert!(
        alice_stack
            .state
            .document_session_summary(txt_doc_id)
            .is_err()
    );

    // Subsequent explicit Save on the transitioned `.txt` session MUST succeed!
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let alice_txt_saved = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_txt_restored.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .expect("explicit Save after diverged in-place Basic restore must succeed");
    assert_eq!(alice_txt_saved.document_version, 3);
    assert!(
        !alice_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&txt_res_id).unwrap(),
            )
            .unwrap()
    );

    // Alice restores `.docx` in-place on LOK -> MUST transition cleanly to live v2/key_v2 session!
    let alice_lok_restored = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: docx_res_id.clone(),
            document_session_id: Some(lok_docx_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(alice_lok_restored.live_version_changed);
    assert!(alice_lok_restored.dirty);
    assert_eq!(alice_lok_restored.document.document_version, 2);
    assert_eq!(alice_lok_restored.document.key_version, 2);
    assert_eq!(
        alice_lok_restored.document.opaque_blob_id,
        alice_lok_restored.live_blob_id
    );
    let new_lok_doc_id = alice_lok_restored.document.document_session_id;
    assert_ne!(new_lok_doc_id, lok_docx_id);
    assert!(!alice_stack.lok.is_document_active(lok_docx_id));
    assert!(alice_stack.lok.is_document_active(new_lok_doc_id));
    assert!(
        alice_stack
            .state
            .document_session_summary(lok_docx_id)
            .is_err()
    );

    // Subsequent explicit Save on the transitioned LOK session MUST succeed!
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let alice_lok_saved = alice_stack
        .lok
        .save_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: new_lok_doc_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .expect("explicit Save after diverged in-place LOK restore must succeed");
    assert_eq!(alice_lok_saved.document_version, 3);
    assert!(
        !alice_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&docx_res_id).unwrap(),
            )
            .unwrap()
    );
}

// ===========================================================================
// 12. [H-1] Post-Logout Concurrent Draft Save Race Leaves Zero Zombie `.vdraft`
// ===========================================================================

#[tokio::test]
async fn e2e_h1_post_logout_race_leaves_zero_zombie_vdrafts() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_h1",
            "alice.h1@veil.test",
            "Alice-H1-Pass!2026",
            "dev_alice_h1_v3",
            "Alice-H1-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "H1 Logout Race")
        .await;
    let ws_id = ws_id_owned.as_str();

    let doc_path = h.work_dir.path().join("logout_race.txt");
    fs::write(&doc_path, "initial logout race document\n").unwrap();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;
    let up = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![doc_path],
    )
    .await
    .unwrap();
    let res_id = up.uploaded[0].resource_id.clone();

    // Repeat several concurrent autosave-vs-logout races: after `logout()` returns, ZERO
    // zombie `.vdraft` files may exist on disk for Alice!
    for round in 0..4usize {
        let cur_sid = if round == 0 {
            sid
        } else {
            h.login_desktop(&stack.state, &alice, true).await
        };
        let opened = stack
            .editor_io
            .open_editable_document(
                &stack.state,
                &stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.to_owned(),
                    resource_id: res_id.clone(),
                    passphrase: None,
                    device_id: Some(alice.device_id.clone()),
                    expected_session_id: Some(cur_sid),
                    close_previous_editor_sessions: false,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        let doc_id = opened.document.document_session_id;
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: doc_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("dirty draft payload round {round}\n"),
                    },
                },
            )
            .unwrap();

        let state_for_save = Arc::clone(&stack.state);
        let editor_for_save = Arc::clone(&stack.editor);
        let lok_for_save = Arc::clone(&stack.lok);
        let state_for_logout = Arc::clone(&stack.state);

        let save_fut = async move {
            save_document_draft_inner(
                &state_for_save,
                &editor_for_save,
                &lok_for_save,
                SaveDocumentDraftRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(cur_sid),
                    editor_kind: None,
                    markdown_content: None,
                    force: false,
                },
            )
            .await
        };
        let logout_fut = async move { state_for_logout.logout().await };

        let (_save_res, logout_res) = tokio::join!(save_fut, logout_fut);
        assert!(logout_res.is_ok(), "logout must succeed cleanly");
        assert!(
            !stack
                .state
                .draft_store()
                .has_draft(
                    &UserId::new(&alice.user_id).unwrap(),
                    &DeviceId::new(&alice.device_id).unwrap(),
                    &WorkspaceId::new(ws_id).unwrap(),
                    &ResourceId::new(&res_id).unwrap(),
                )
                .unwrap(),
            "round {round}: ZERO zombie .vdraft files may survive logout()"
        );
    }
}

// ===========================================================================
// 13. [H-3] `StorageError::NotFound` During Concurrent Rotation Preserves `.vdraft`
// ===========================================================================

#[tokio::test]
async fn e2e_h3_storage_not_found_concurrent_rotation_preserves_draft_then_retries_cleanly() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_h3",
            "alice.h3@veil.test",
            "Alice-H3-Pass!2026",
            "dev_alice_h3_v3",
            "Alice-H3-Ks!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_h3",
            "bob.h3@veil.test",
            "Bob-H3-Pass!2026",
            "dev_bob_h3_v3",
            "Bob-H3-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "H3 Concurrent Rotation")
        .await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let doc_path = h.work_dir.path().join("concurrent_rotate.txt");
    fs::write(&doc_path, "v1 baseline content\n").unwrap();

    let alice_direct = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_direct.state, &alice, true).await;
    h.refresh_step_up(&alice_direct.state, &alice).await;
    let up = upload_workspace_files_from_paths_inner(
        &alice_direct.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![doc_path],
    )
    .await
    .unwrap();
    let res_id = up.uploaded[0].resource_id.clone();

    // Alice opens, edits, and autosaves a local draft, then simulates crash/purge.
    let a_open = alice_direct
        .editor_io
        .open_editable_document(
            &alice_direct.state,
            &alice_direct.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let a_doc_id = a_open.document.document_session_id;
    let blob_v1 = a_open.document.opaque_blob_id.clone();
    let _ = alice_direct
        .editor
        .apply_edit(
            &alice_direct.state,
            EditorApplyEditRequest {
                document_session_id: a_doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "ALICE_UNSAVED_DRAFT_MUST_SURVIVE_ROTATION\n".to_owned(),
                },
            },
        )
        .unwrap();
    let saved_draft = save_document_draft_inner(
        &alice_direct.state,
        &alice_direct.editor,
        &alice_direct.lok,
        SaveDocumentDraftRequest {
            document_session_id: a_doc_id,
            expected_session_id: Some(alice_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved_draft.saved);
    let _ = alice_direct.state.lock_session();

    // Prepare Bob's session ready to perform a real key-rotating save (`blob_v1` -> `blob_v2`).
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    let bob_open = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_doc_id = bob_open.document.document_session_id;
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_doc_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "bob concurrent rotated commit v2\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;

    // Proxy intercepts Alice's FIRST capability retrieval for `res_id`, lets `veil-server`
    // return `blob_v1`, and THEN triggers Bob's key-rotating save (`blob_v2` created, `blob_v1`
    // deleted from sync_root) BEFORE returning the stale `blob_v1` response to Alice!
    let upstream_url = h.server_url.clone();
    let rotated_once = Arc::new(AtomicBool::new(false));
    let rotated_flag = Arc::clone(&rotated_once);
    let res_id_match = res_id.clone();
    let bob_state_arc = Arc::clone(&bob_stack.state);
    let bob_editor_arc = Arc::clone(&bob_stack.editor);
    let bob_io_arc = Arc::clone(&bob_stack.editor_io);
    let bob_dev_id = bob.device_id.clone();
    let sync_root_path = h.sync_root.path().to_path_buf();
    let blob_v1_for_proxy = blob_v1.clone();
    let proxy_client = Client::new();

    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream = upstream_url.clone();
        let rotated = Arc::clone(&rotated_flag);
        let target_res = res_id_match.clone();
        let bob_state = Arc::clone(&bob_state_arc);
        let bob_editor = Arc::clone(&bob_editor_arc);
        let bob_io = Arc::clone(&bob_io_arc);
        let bob_dev = bob_dev_id.clone();
        let sync_root = sync_root_path.clone();
        let old_blob = blob_v1_for_proxy.clone();
        let client = proxy_client.clone();
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
            let headers = req.headers().clone();
            let body_bytes: Bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap_or_default();
            let is_doc_key_req = path_and_query.contains("/v1/keys/envelopes/retrieve")
                && (path_and_query.contains(&target_res)
                    || std::str::from_utf8(&body_bytes).is_ok_and(|s| s.contains(&target_res)));

            let target = format!("{upstream}{path_and_query}");
            let mut out_req = client.request(method, target);
            for (name, val) in &headers {
                if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
                    out_req = out_req.header(name, val);
                }
            }
            let upstream_resp = out_req.body(body_bytes).send().await.unwrap();
            let status = AxumStatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
            let resp_headers = upstream_resp.headers().clone();
            let resp_body = upstream_resp.bytes().await.unwrap();

            // Right after Alice gets `blob_v1` from the server, Bob commits a rotated save
            // (`blob_v2`) and removes `blob_v1` from blind storage -> Alice's `get_blob(blob_v1)`
            // hits `StorageError::NotFound`!
            if is_doc_key_req && status.is_success() && !rotated.swap(true, Ordering::SeqCst) {
                let _ = bob_io
                    .save_document(
                        &bob_state,
                        &bob_editor,
                        EditorSaveDocumentRequest {
                            document_session_id: bob_doc_id,
                            passphrase: None,
                            device_id: Some(bob_dev),
                            expected_session_id: Some(bob_sid),
                            rotate_key: true,
                            cipher_suite: None,
                            additional_recipient_users: Vec::new(),
                            close_after_save: true,
                        },
                    )
                    .await
                    .unwrap();
                let old_blob_path = find_file_named(&sync_root, &old_blob);
                if let Some(p) = old_blob_path {
                    let _ = fs::remove_file(p);
                }
            }

            let mut builder = AxumResponse::builder().status(status);
            for (name, val) in &resp_headers {
                if name != axum::http::header::TRANSFER_ENCODING
                    && name != axum::http::header::CONTENT_LENGTH
                {
                    builder = builder.header(name, val);
                }
            }
            builder.body(axum::body::Body::from(resp_body)).unwrap()
        }
    }));
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    // Alice reconnects via proxy and attempts restore -> hits `StorageError::NotFound` on `blob_v1`,
    // re-probes server, detects `blob_v2 != blob_v1` -> MUST return `Conflict` WITHOUT wiping `.vdraft`!
    let alice_proxy =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{proxy_addr}"));
    let alice_sid2 = h.login_desktop(&alice_proxy.state, &alice, true).await;
    let first_err = restore_document_draft_inner(
        &alice_proxy.state,
        &alice_proxy.editor,
        &alice_proxy.editor_io,
        &alice_proxy.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        rotated_once.load(Ordering::SeqCst),
        "proxy must have triggered concurrent rotation"
    );
    assert!(
        matches!(first_err, DesktopError::Conflict(_)),
        "concurrent rotation NotFound must fail closed with Conflict (NOT DraftAccessRevoked), got: {first_err:?}"
    );
    assert!(
        alice_proxy
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_id).unwrap(),
            )
            .unwrap(),
        "H-3: .vdraft MUST be preserved intact on disk after concurrent rotation NotFound"
    );

    // Subcase B: Transient missing `blob_v2` on storage while `current_blob_id` is unchanged
    // AND manifest still confirms `Present` -> MUST fail closed with StorageError::NotFound
    // WITHOUT wiping `.vdraft`!
    let probe_open = alice_proxy
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            device_id: Some(alice.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    let blob_v2 = probe_open.opaque_blob_id.clone();
    assert_ne!(blob_v2, blob_v1);
    let _ = alice_proxy
        .state
        .close_document_session(probe_open.document_session_id);

    let blob_v2_path = find_file_named(h.sync_root.path(), &blob_v2).expect("blob_v2 on disk");
    let blob_v2_bak = blob_v2_path.with_extension("bak");
    fs::rename(&blob_v2_path, &blob_v2_bak).unwrap();

    let transient_err = restore_document_draft_inner(
        &alice_proxy.state,
        &alice_proxy.editor,
        &alice_proxy.editor_io,
        &alice_proxy.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            transient_err,
            DesktopError::Storage(veil_storage::StorageError::NotFound { .. })
        ),
        "transient missing blob with Present manifest must return StorageError::NotFound, got: {transient_err:?}"
    );
    assert!(
        alice_proxy
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_id).unwrap(),
            )
            .unwrap(),
        "H-3: .vdraft MUST stay intact when blob is transiently missing but manifest is Present"
    );

    // Restore `blob_v2` file and retry Alice's restore -> MUST succeed with `live_version_changed == true`!
    fs::rename(&blob_v2_bak, &blob_v2_path).unwrap();
    let retried = restore_document_draft_inner(
        &alice_proxy.state,
        &alice_proxy.editor,
        &alice_proxy.editor_io,
        &alice_proxy.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid2),
            target_editor: None,
        },
    )
    .await
    .unwrap();
    assert!(retried.dirty);
    assert!(retried.live_version_changed);
    assert_eq!(
        retried.editor_buffer.as_ref().unwrap().content,
        EditableDocumentContent::Txt {
            text: "ALICE_UNSAVED_DRAFT_MUST_SURVIVE_ROTATION\n".to_owned(),
        }
    );
}

fn find_file_named(root: &Path, filename: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_named(&path, filename) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(filename) {
            return Some(path);
        }
    }
    None
}

// ===========================================================================
// 14. [M-1] Stale Autosave Racing Full Save Does Not Resurrect `.vdraft`
// ===========================================================================

#[tokio::test]
async fn e2e_m1_stale_autosave_racing_full_save_does_not_resurrect_vdraft() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m1",
            "alice.m1@veil.test",
            "Alice-M1-Pass!2026",
            "dev_alice_m1_v3",
            "Alice-M1-Ks!2026",
        )
        .await;
    let ws_id_owned = h.create_workspace(&mut admin, &alice, "M1 Save Race").await;
    let ws_id = ws_id_owned.as_str();

    let doc_path = h.work_dir.path().join("save_race.txt");
    fs::write(&doc_path, "v1 initial\n").unwrap();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;
    let up = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![doc_path],
    )
    .await
    .unwrap();
    let res_id = up.uploaded[0].resource_id.clone();

    let opened = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let doc_id = opened.document.document_session_id;

    for round in 0..4usize {
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: doc_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("concurrent full save race content round {round}\n"),
                    },
                },
            )
            .unwrap();
        // Pre-seed a `.vdraft` so Full Save definitely has something to clean up.
        let seeded = save_document_draft_inner(
            &stack.state,
            &stack.editor,
            &stack.lok,
            SaveDocumentDraftRequest {
                document_session_id: doc_id,
                expected_session_id: Some(sid),
                editor_kind: None,
                markdown_content: None,
                force: false,
            },
        )
        .await
        .unwrap();
        assert!(seeded.saved);

        // Apply one more edit and race `save_document_draft_inner` against Full Save!
        let _ = stack
            .editor
            .apply_edit(
                &stack.state,
                EditorApplyEditRequest {
                    document_session_id: doc_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: format!("final committed content round {round}\n"),
                    },
                },
            )
            .unwrap();
        h.refresh_step_up(&stack.state, &alice).await;

        let state_a = Arc::clone(&stack.state);
        let editor_a = Arc::clone(&stack.editor);
        let lok_a = Arc::clone(&stack.lok);
        let state_b = Arc::clone(&stack.state);
        let editor_b = Arc::clone(&stack.editor);
        let io_b = Arc::clone(&stack.editor_io);
        let dev_b = alice.device_id.clone();

        let draft_fut = async move {
            save_document_draft_inner(
                &state_a,
                &editor_a,
                &lok_a,
                SaveDocumentDraftRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(sid),
                    editor_kind: None,
                    markdown_content: None,
                    force: false,
                },
            )
            .await
        };
        let full_save_fut = async move {
            io_b.save_document(
                &state_b,
                &editor_b,
                EditorSaveDocumentRequest {
                    document_session_id: doc_id,
                    passphrase: None,
                    device_id: Some(dev_b),
                    expected_session_id: Some(sid),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
        };

        let (_draft_res, full_res) = tokio::join!(draft_fut, full_save_fut);
        assert!(full_res.is_ok(), "Full Save must succeed in round {round}");
        assert!(
            !stack
                .state
                .draft_store()
                .has_draft(
                    &UserId::new(&alice.user_id).unwrap(),
                    &DeviceId::new(&alice.device_id).unwrap(),
                    &WorkspaceId::new(ws_id).unwrap(),
                    &ResourceId::new(&res_id).unwrap(),
                )
                .unwrap(),
            "M-1 round {round}: stale autosave racing Full Save MUST NOT resurrect .vdraft"
        );
    }
}

// ===========================================================================
// 15. [M-4 & Low] Clean Autosave Skips LOK Export & Rejects `%PDF-` Markdown
// ===========================================================================

#[tokio::test]
async fn e2e_m4_clean_autosave_skips_lok_export_and_rejects_pdf_markdown_magic() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m4",
            "alice.m4@veil.test",
            "Alice-M4-Pass!2026",
            "dev_alice_m4_v3",
            "Alice-M4-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "M4 Clean Skip")
        .await;
    let ws_id = ws_id_owned.as_str();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    // 1. Clean LOK `.docx` session: `save_document_draft_inner(force: false)` MUST short-circuit
    //    without invoking LOK `SaveDocument` export or writing a `.vdraft`.
    let created_docx = create_office_document_inner(
        &stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "CleanLokSkip".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let lok_opened = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(created_docx.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let lok_doc_id = lok_opened.document.document_session_id;
    assert_eq!(stack.lok.is_document_dirty(lok_doc_id), Some(false));

    let clean_lok_resp = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: lok_doc_id,
            expected_session_id: Some(sid),
            editor_kind: Some(DraftEditorKind::RichOffice),
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!clean_lok_resp.saved);
    assert!(clean_lok_resp.skipped_unchanged);
    assert_eq!(clean_lok_resp.ciphertext_bytes, 0);
    assert!(
        !stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&created_docx.resource_id).unwrap(),
            )
            .unwrap()
    );

    // 2. Markdown Wiki session: clean tick skips cleanly, AND `%PDF-` disguised `markdown_content`
    //    is rejected fail-closed BEFORE cloning/mutating the active Markdown buffer!
    h.refresh_step_up(&stack.state, &alice).await;
    let wiki_page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.to_owned(),
            virtual_path: "/CleanWiki.md".to_owned(),
            initial_content: SecretText::new("# Clean Wiki\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let wiki_open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: wiki_page.resource_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let wiki_doc_id = wiki_open.document.document_session_id;

    let clean_wiki_resp = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: wiki_doc_id,
            expected_session_id: Some(sid),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(!clean_wiki_resp.saved);
    assert!(clean_wiki_resp.skipped_unchanged);

    let pdf_err = save_document_draft_inner(
        &stack.state,
        &stack.editor,
        &stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: wiki_doc_id,
            expected_session_id: Some(sid),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("%PDF-1.7\nspoofed payload".to_owned())),
            force: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(pdf_err, DesktopError::InvalidInput(_)));
    let parsed_after = wiki_parse_active_document_inner(
        &stack.state,
        &stack.editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: wiki_doc_id,
            expected_session_id: Some(sid),
        },
    )
    .unwrap();
    let ast_json = serde_json::to_string(&parsed_after).unwrap();
    assert!(ast_json.contains("Clean Wiki"));
    assert!(!ast_json.contains("%PDF-1.7"));
}

// ===========================================================================
// 16. [H-4 & H-5] Empty/Corrupted LOK Draft Preserves Active Session on Diverged
//     In-Place Restore & Kills Zombie Worker on Reload Failure
// ===========================================================================

#[tokio::test]
async fn e2e_h4_h5_corrupted_empty_lok_draft_preserves_active_session_and_reaps_failed_reload() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_h4",
            "alice.h4@veil.test",
            "Alice-H4-Pass!2026",
            "dev_alice_h4_v3",
            "Alice-H4-Ks!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_h4",
            "bob.h4@veil.test",
            "Bob-H4-Pass!2026",
            "dev_bob_h4_v3",
            "Bob-H4-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "H4 H5 LOK Prevalidate")
        .await;
    let ws_id = ws_id_owned.as_str();
    h.grant_workspace_member(&alice, ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    h.refresh_step_up(&alice_stack.state, &alice).await;

    let created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "PrevalidateLok".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let res_id = created.resource_id.clone();

    // Alice opens `.docx` in LOK.
    let lok_open = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(res_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let alice_doc_id = lok_open.document.document_session_id;
    assert!(alice_stack.lok.is_document_active(alice_doc_id));

    // Bob edits & saves v2 remotely so Alice's open `alice_doc_id` is diverged (`in_place_diverged == true`).
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    let bob_open = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(res_id.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .lok
        .post_key(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: bob_open.document.document_session_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'X'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = bob_stack
        .lok
        .save_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: bob_open.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();

    // Persist an encrypted **empty** (0-byte) `.vdraft` for Alice targeting RichOffice.
    let store = SessionStore::new(alice.config_dir.clone());
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&alice_dev_id)).unwrap();
    let reg = PurgeRegistry::new();
    let alice_kp = ks
        .unlock_with_policy(
            &SecretText::new(alice.passphrase.clone()),
            &reg,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
    let empty_buf = SecretBuffer::with_policy([], MemoryLockPolicy::NoLock).unwrap();
    let empty_meta = DraftMetadata::for_plaintext(
        "/PrevalidateLok.docx",
        "PrevalidateLok.docx",
        DraftEditorKind::RichOffice,
        Some(lok_open.document.opaque_blob_id.clone()),
        lok_open.document.document_version,
        lok_open.document.key_version,
        h.clock.now(),
        &empty_buf,
    )
    .unwrap();
    alice_stack
        .state
        .draft_store()
        .put_draft_with_keypair(
            &UserId::new(&alice.user_id).unwrap(),
            &DeviceId::new(&alice.device_id).unwrap(),
            &WorkspaceId::new(ws_id).unwrap(),
            &ResourceId::new(&res_id).unwrap(),
            &alice_kp,
            &empty_meta,
            &empty_buf,
            CipherSuite::Aes256Gcm,
            &reg,
        )
        .unwrap();

    // [H-4] Diverged in-place LOK restore with empty draft MUST fail closed BEFORE tearing down
    // Alice's active LOK worker or closing `alice_doc_id`!
    let empty_err = restore_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: Some(alice_doc_id),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(empty_err, DesktopError::InvalidInput(_)),
        "expected InvalidInput on empty LOK draft pre-validation, got: {empty_err:?}"
    );
    assert!(
        alice_stack.lok.is_document_active(alice_doc_id),
        "H-4: active LOK worker MUST remain alive when recovered draft fails host pre-validation"
    );
    assert!(
        alice_stack
            .state
            .document_session_summary(alice_doc_id)
            .is_ok(),
        "H-4: active open document session MUST remain open when recovered draft fails pre-validation"
    );
}

// ===========================================================================
// 17. [M-2] Session-Switch During Restore Returns `SessionLocked` Without
//     Wiping `.vdraft`
// ===========================================================================

#[tokio::test]
async fn e2e_m2_session_switch_during_restore_returns_session_locked_without_wiping_draft() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m2",
            "alice.m2@veil.test",
            "Alice-M2-Pass!2026",
            "dev_alice_m2_v3",
            "Alice-M2-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "M2 Session Switch")
        .await;
    let ws_id = ws_id_owned.as_str();

    let doc_path = h.work_dir.path().join("session_switch.txt");
    fs::write(&doc_path, "baseline m2 text\n").unwrap();

    let direct_stack = h.build_desktop_stack(&alice.config_dir);
    let direct_sid = h.login_desktop(&direct_stack.state, &alice, true).await;
    h.refresh_step_up(&direct_stack.state, &alice).await;
    let up = upload_workspace_files_from_paths_inner(
        &direct_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(direct_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![doc_path],
    )
    .await
    .unwrap();
    let res_id = up.uploaded[0].resource_id.clone();

    let open_dto = direct_stack
        .editor_io
        .open_editable_document(
            &direct_stack.state,
            &direct_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(direct_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = direct_stack
        .editor
        .apply_edit(
            &direct_stack.state,
            EditorApplyEditRequest {
                document_session_id: open_dto.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "DRAFT_MUST_NOT_BE_WIPED_ON_SESSION_SWITCH\n".to_owned(),
                },
            },
        )
        .unwrap();
    let saved = save_document_draft_inner(
        &direct_stack.state,
        &direct_stack.editor,
        &direct_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: open_dto.document.document_session_id,
            expected_session_id: Some(direct_sid),
            editor_kind: None,
            markdown_content: None,
            force: false,
        },
    )
    .await
    .unwrap();
    assert!(saved.saved);
    let _ = direct_stack.state.lock_session();

    // Spawn a proxy that locks/switches Alice's session MID-FLIGHT during live server check
    // AND returns HTTP 403 `FORBIDDEN` (which would wipe `.vdraft` if session continuity were
    // not checked before wiping!).
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_stack =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{proxy_addr}"));

    let state_for_proxy = Arc::clone(&proxy_stack.state);
    let upstream_url = h.server_url.clone();
    let target_res_for_proxy = res_id.clone();
    let switched_once = Arc::new(AtomicBool::new(false));
    let switched_flag = Arc::clone(&switched_once);
    let proxy_client = Client::new();

    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream = upstream_url.clone();
        let target_res = target_res_for_proxy.clone();
        let switched = Arc::clone(&switched_flag);
        let state_ref = Arc::clone(&state_for_proxy);
        let client = proxy_client.clone();
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
            let headers = req.headers().clone();
            let body_bytes: Bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap_or_default();
            if path_and_query.contains("/v1/keys/envelopes/retrieve")
                && (path_and_query.contains(&target_res)
                    || std::str::from_utf8(&body_bytes).is_ok_and(|s| s.contains(&target_res)))
                && !switched.swap(true, Ordering::SeqCst)
            {
                // Lock/switch the active session while restore's server call is in flight,
                // then return an authoritative 403 FORBIDDEN response (which would otherwise
                // trigger revocation `.vdraft` wipe!).
                let _ = state_ref.lock_session();
                return (
                    AxumStatusCode::FORBIDDEN,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"error":{"code":"FORBIDDEN","message":"simulated mid-switch revocation"}}"#,
                )
                    .into_response();
            }

            let target = format!("{upstream}{path_and_query}");
            let mut out_req = client.request(method, target);
            for (name, val) in &headers {
                if name != axum::http::header::HOST && name != axum::http::header::CONTENT_LENGTH {
                    out_req = out_req.header(name, val);
                }
            }
            let upstream_resp = out_req.body(body_bytes).send().await.unwrap();
            let status = AxumStatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
            let resp_headers = upstream_resp.headers().clone();
            let resp_body = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (name, val) in &resp_headers {
                if name != axum::http::header::TRANSFER_ENCODING
                    && name != axum::http::header::CONTENT_LENGTH
                {
                    builder = builder.header(name, val);
                }
            }
            builder.body(axum::body::Body::from(resp_body)).unwrap()
        }
    }));
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let proxy_sid = h.login_desktop(&proxy_stack.state, &alice, true).await;
    let err = restore_document_draft_inner(
        &proxy_stack.state,
        &proxy_stack.editor,
        &proxy_stack.editor_io,
        &proxy_stack.lok,
        &NoopLokEventSink,
        RestoreDocumentDraftRequest {
            workspace_id: ws_id.to_owned(),
            resource_id: res_id.clone(),
            document_session_id: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(proxy_sid),
            target_editor: None,
        },
    )
    .await
    .unwrap_err();
    assert!(switched_once.load(Ordering::SeqCst));
    assert!(
        matches!(err, DesktopError::SessionLocked(_)),
        "M-2: session switch during restore MUST return SessionLocked (not DraftAccessRevoked), got: {err:?}"
    );
    assert!(
        proxy_stack
            .state
            .draft_store()
            .has_draft(
                &UserId::new(&alice.user_id).unwrap(),
                &DeviceId::new(&alice.device_id).unwrap(),
                &WorkspaceId::new(ws_id).unwrap(),
                &ResourceId::new(&res_id).unwrap(),
            )
            .unwrap(),
        "M-2: .vdraft MUST NOT be wiped when the original session was locked/switched mid-restore"
    );
}

// ===========================================================================
// 18. [H-2 & M-5] Pre-Lock Flush Prioritizes Fast Basic/Markdown Before LOK
// ===========================================================================

#[tokio::test]
async fn e2e_h2_m5_pre_lock_flush_prioritizes_basic_and_markdown_before_lok() {
    let h = DraftE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_m5",
            "alice.m5@veil.test",
            "Alice-M5-Pass!2026",
            "dev_alice_m5_v3",
            "Alice-M5-Ks!2026",
        )
        .await;
    let ws_id_owned = h
        .create_workspace(&mut admin, &alice, "M5 Flush Priority")
        .await;
    let ws_id = ws_id_owned.as_str();

    let txt_path = h.work_dir.path().join("fast_basic.txt");
    fs::write(&txt_path, "basic v1\n").unwrap();

    let stack = h.build_desktop_stack(&alice.config_dir);
    let sid = h.login_desktop(&stack.state, &alice, true).await;
    h.refresh_step_up(&stack.state, &alice).await;

    let up_txt = upload_workspace_files_from_paths_inner(
        &stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_path],
    )
    .await
    .unwrap();
    let txt_res_id = up_txt.uploaded[0].resource_id.clone();

    let wiki_page = wiki_create_page_inner(
        &stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.to_owned(),
            virtual_path: "/FastWiki.md".to_owned(),
            initial_content: SecretText::new("# Fast Wiki\n".to_owned()),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let md_res_id = wiki_page.resource_id.clone();

    let office_doc = create_office_document_inner(
        &stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.to_owned(),
            folder_path: "/".to_owned(),
            title: "SlowLok".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let lok_res_id = office_doc.resource_id.clone();

    // Open LOK FIRST (so it appears first in map order if unsorted), then Basic & Markdown,
    // and mark all 3 dirty without persisting any `.vdraft` yet.
    let lok_open = stack
        .lok
        .open_document(
            &stack.state,
            &stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.to_owned()),
                resource_id: Some(lok_res_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(sid),
                close_previous_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack
        .lok
        .post_key(
            &stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: lok_open.document.document_session_id,
                expected_session_id: Some(sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'L'),
                key_code: 0,
            },
        )
        .await
        .unwrap();

    let txt_open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: txt_res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: txt_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "dirty basic pre-lock flush\n".to_owned(),
                },
            },
        )
        .unwrap();

    let md_open = stack
        .editor_io
        .open_editable_document(
            &stack.state,
            &stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.to_owned(),
                resource_id: md_res_id.clone(),
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = stack
        .editor
        .apply_edit(
            &stack.state,
            EditorApplyEditRequest {
                document_session_id: md_open.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Dirty Wiki pre-lock flush\n".to_owned(),
                },
            },
        )
        .unwrap();

    // Run bounded pre-lock flush -> all 3 drafts must be persisted & 100% of RAM scrubbed!
    let lock_resp =
        lock_session_with_bounded_draft_flush(&stack.state, &stack.editor, &stack.lok).await;
    assert_eq!(lock_resp.status, SessionLifecycleStatus::Locked);
    assert_eq!(stack.state.open_document_session_count(), 0);
    assert_eq!(stack.editor.active_session_ids(), Vec::<Uuid>::new());
    assert!(
        !stack
            .lok
            .is_document_active(lok_open.document.document_session_id)
    );

    let uid = UserId::new(&alice.user_id).unwrap();
    let did = DeviceId::new(&alice.device_id).unwrap();
    let wsid = WorkspaceId::new(ws_id).unwrap();
    let txt_hdr = stack
        .state
        .draft_store()
        .read_draft_header(&uid, &did, &wsid, &ResourceId::new(&txt_res_id).unwrap())
        .unwrap()
        .expect("Basic draft must be flushed before lock");
    let md_hdr = stack
        .state
        .draft_store()
        .read_draft_header(&uid, &did, &wsid, &ResourceId::new(&md_res_id).unwrap())
        .unwrap()
        .expect("Markdown draft must be flushed before lock");
    let lok_hdr = stack
        .state
        .draft_store()
        .read_draft_header(&uid, &did, &wsid, &ResourceId::new(&lok_res_id).unwrap())
        .unwrap()
        .expect("LOK draft must be flushed before lock");
    assert!(
        txt_hdr.updated_at <= lok_hdr.updated_at && md_hdr.updated_at <= lok_hdr.updated_at,
        "M-5: fast Basic and Markdown sessions must flush before LOK sessions"
    );
}
