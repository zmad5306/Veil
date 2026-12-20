//! End-to-end integration tests for Story #193: Actionable Conflict Resolution
//! (`save_document_as_copy`, `reload_document_session`, `force_overwrite_document_session`)
//! across all 3 editors (Basic, Rich Office / mock-LOK, Markdown Wiki) against a Keystore v3,
//! post-quantum hybrid KEM, DPoP-enforced `veil-server`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::similar_names
)]

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
use veil_cli::envelope_codec::{
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    unwrap_dek_with_workspace_key_from_server, unwrap_workspace_key_from_server,
};
use veil_cli::{
    Cli, CliClock, EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION_V3, ScriptedSecretInput,
    SecretText, SessionStore, VeilApiClient, ephemeral_retrieve_verified,
    run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    DEFAULT_CHUNK_SIZE, EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, OpaqueBlobName,
    PayloadKey, PurgeRegistry, SealedBlob,
};
use veil_desktop::{
    CreateOfficeDocumentRequest, CreateWikiPageRequest, CreateWorkspaceFolderRequest,
    DesktopAppState, DesktopError, DesktopRuntimeConfig, DisplayProtectionConfig,
    DisplayProtectionEnforcement, DisplayProtectionManager, DraftEditorKind,
    EditableDocumentContent, EditableDocumentFormat, EditorApplyEditRequest, EditorEditOperation,
    EditorIoOpenRequest, EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest,
    ForceOverwriteDocumentSessionRequest, ListRecoverableDraftsRequest, LoginRequest,
    LokBridgeConfig, LokBridgeManager, LokEventSink, LokOpenDocumentRequest, LokPostKeyRequest,
    LokWorkerLaunchMode, NoopLokEventSink, OfficeDocumentFormat, OpenDocumentSessionRequest,
    ParseActiveWikiDocumentRequest, ReloadDocumentSessionRequest, RenameWorkspaceItemRequest,
    RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest, SaveDocumentAsCopyRequest,
    SaveDocumentDraftRequest, SessionLifecycleStatus, ShareDocumentWithUserRequest,
    StorageBackendConfig, UnlockVaultRequest, UploadWorkspaceFilesRequest, VerifyTotpRequest,
    WorkspaceItemKind, create_office_document_inner, create_workspace_folder_inner,
    force_overwrite_document_session_inner, list_recoverable_drafts_inner,
    reload_document_session_inner, rename_workspace_item_inner, revoke_account_device_inner,
    rotate_workspace_wkek_inner, save_document_as_copy_inner, save_document_draft_inner,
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
use veil_storage::{
    BlobAddress, BlobId, BlobStream, NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend,
    WriteCondition,
};

const BOOTSTRAP_SECRET: &str = "story-193-conflict-e2e-bootstrap-token";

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
                .verify_synthetic_query("main", "win32", "mid_lok_reload_trip");
        }
    }
}

struct ConflictE2eHarness {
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

impl ConflictE2eHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "9c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x9c; 32]);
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
            policy_store,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    async fn install_workspace_watermark_rule(
        &self,
        ws_id: &str,
        actor_user_id: &str,
        label: &str,
    ) -> AbacRule {
        let now = self.clock.now();
        let rule = AbacRule {
            rule_id: Uuid::new_v4(),
            workspace_id: WorkspaceId::new(ws_id).unwrap(),
            resource_id: None,
            effect: AbacEffect::Allow,
            priority: 100,
            condition: AbacCondition::Always,
            capabilities: Some(CapabilityConstraints {
                access_mode: AccessMode::Editable,
                watermark_required: true,
                watermark_label: Some(label.to_owned()),
                max_session_ttl_secs: None,
            }),
            enabled: true,
            created_by: UserId::new(actor_user_id).unwrap(),
            created_at: now,
            updated_at: now,
        };
        self.policy_store
            .create_abac_rule(rule.clone())
            .await
            .unwrap();
        rule
    }

    async fn update_workspace_watermark_label(&self, rule: &mut AbacRule, new_label: &str) {
        if let Some(ref mut caps) = rule.capabilities {
            caps.watermark_label = Some(new_label.to_owned());
        }
        rule.updated_at = self.clock.now();
        self.policy_store
            .update_abac_rule(rule.clone())
            .await
            .unwrap();
    }

    /// Genuinely AEAD-seals `new_payload` under the active team-pool document DEK and overwrites
    /// its remote blind-storage `.vblob` with incremented `DocumentMetadata.version`.
    async fn overwrite_remote_team_pool_blob_payload(
        &self,
        actor: &ProvisionedUser,
        ws_id: &str,
        res_id: &str,
        new_payload: &[u8],
    ) {
        let store = SessionStore::new(actor.config_dir.clone());
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let dev_id = DeviceId::new(&actor.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new(actor.passphrase.clone()), &reg)
                .unwrap(),
        );
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(dev_id.clone(), kp_handle.clone());

        self.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(self.generate_totp_code(&actor.totp_secret)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);

        let core_ws_id = WorkspaceId::new(ws_id).unwrap();
        let crypto_ws_id = veil_crypto::WorkspaceId::parse(ws_id).unwrap();
        let storage_ws_id = core_ws_id.to_storage_id().unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let doc_res = ResourceId::new(res_id).unwrap();

        let manifest_ret = ephemeral_retrieve_verified(
            &api,
            &store,
            &sess,
            None,
            &core_ws_id,
            &manifest_res,
            &dev_id,
            None,
            self.clock.now(),
        )
        .await
        .unwrap();
        let manifest_env = manifest_ret
            .envelopes
            .iter()
            .find(|e| {
                e.recipient_device_id == dev_id.as_str()
                    && e.key_version == manifest_ret.current_key_version
            })
            .unwrap();
        let (wkek_buf, _manifest_cipher) = kp_handle.with_lock(|kp| {
            unwrap_workspace_key_from_server(
                manifest_env,
                kp,
                core_ws_id.as_str(),
                dev_id.as_str(),
                manifest_ret.current_key_version,
                MemoryLockPolicy::NoLock,
            )
            .unwrap()
        });

        let doc_ret = ephemeral_retrieve_verified(
            &api,
            &store,
            &sess,
            None,
            &core_ws_id,
            &doc_res,
            &dev_id,
            None,
            self.clock.now(),
        )
        .await
        .unwrap();
        let wwd = doc_ret.workspace_wrapped_dek.as_ref().unwrap();
        let (dek_buf, cipher_suite) = unwrap_dek_with_workspace_key_from_server(
            wwd,
            &wkek_buf,
            core_ws_id.as_str(),
            doc_res.as_str(),
            doc_ret.current_key_version,
            wwd.wk_version,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
        let dek_key = PayloadKey::from_secret_buffer(dek_buf).unwrap();

        let blob_name = OpaqueBlobName::parse(&doc_ret.current_blob_id).unwrap();
        let blob_addr = BlobAddress::new(
            storage_ws_id.clone(),
            BlobId::new(blob_name.as_str()).unwrap(),
        );
        let backend = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            self.sync_root.path(),
        ))
        .unwrap();
        backend.mount_workspace(&storage_ws_id).await.unwrap();
        let (existing_bytes, _) = backend
            .get_blob(&blob_addr)
            .await
            .unwrap()
            .into_bytes_bounded(16 * 1024 * 1024)
            .await
            .unwrap();
        let existing_sealed = SealedBlob {
            workspace_id: crypto_ws_id.clone(),
            blob_name: blob_name.clone(),
            bytes: existing_bytes,
        };
        let (mut meta, _) = existing_sealed
            .open(&dek_key, doc_res.as_str().as_bytes())
            .unwrap();
        meta.version += 1;
        meta.modified_at = self.clock.now();
        meta.plaintext_size = Some(new_payload.len() as u64);

        let next_sealed = SealedBlob::seal_with_name(
            crypto_ws_id,
            blob_name,
            &meta,
            new_payload,
            cipher_suite,
            &dek_key,
            doc_res.as_str().as_bytes(),
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap();
        backend
            .put_blob_atomic(
                &blob_addr,
                BlobStream::from_bytes(next_sealed.bytes),
                WriteCondition::Any,
            )
            .await
            .unwrap();
        sess.purge();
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
        let password = "AdminConflictPw!2026";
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
        let admin_cfg = self.work_dir.path().join("cfg_admin_conflict_e2e");
        let admin_dev = DeviceId::new("dev_admin_conflict_01").unwrap();
        let admin_pass = "AdminConflictDpop!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in =
                ScriptedSecretInput::from_stdin_lines(["AdminConflictPw!2026", &code]);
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

    async fn enroll_extra_device(&self, user: &ProvisionedUser, device_id: &str, passphrase: &str) {
        let extra_cfg = self.work_dir.path().join(format!("cfg_extra_{device_id}"));
        fs::create_dir_all(&extra_cfg).unwrap();
        self.advance_totp_window();
        let login_code = self.generate_totp_code(&user.totp_secret);
        let mut login_in =
            ScriptedSecretInput::from_stdin_lines([user.password.clone(), login_code]);
        let _ = self
            .run_cli(
                &extra_cfg,
                &[
                    "login",
                    "--email",
                    &user.email,
                    "--password-stdin",
                    "--totp-stdin",
                ],
                &mut login_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&user.totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let _ = self
            .run_cli(
                &extra_cfg,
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

    fn list_all_vblobs(&self) -> BTreeSet<String> {
        let mut blobs = BTreeSet::new();
        let mut stack = vec![self.sync_root.path().to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                {
                    blobs.insert(name.to_owned());
                }
            }
        }
        blobs
    }
}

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
// 1. Save as Copy across all 3 editors (Basic, mock-LOK, Markdown Wiki),
//    sibling collision -2/-3, original draft preservation, restricted copy
// ===========================================================================
#[tokio::test]
async fn e2e_save_document_as_copy_all_editors_collisions_restricted_and_draft_preservation() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_copy",
            "alice_copy@veil.test",
            "AliceCopyPw!2026",
            "dev_alice_copy_v3",
            "AliceCopyKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_copy",
            "bob_copy@veil.test",
            "BobCopyPw!2026",
            "dev_bob_copy_v3",
            "BobCopyKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Conflict Copy Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    // --- 1A. Basic `.txt` document ---
    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Quarterly_Plan.txt");
    fs::write(&txt_file, b"Shared Q1 baseline.\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let txt_res_id = uploaded.uploaded[0].resource_id.clone();

    let alice_txt = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_txt = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Both edit concurrently; Bob saves first.
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_txt.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob authoritative basic save.\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_txt.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_txt.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "ALICE_UNIQUE_COPY_TEXT_SECRET_193".to_owned(),
                },
            },
        )
        .unwrap();
    let draft_resp = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_txt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: None,
            force: true,
        },
    )
    .await
    .unwrap();
    assert!(draft_resp.saved);

    // Alice's normal save hits `storage_conflict`.
    let conflict_err = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_txt.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(conflict_err.ipc_code(), "storage_conflict");

    // Passing `markdown_content` for a Basic `.txt` session MUST fail closed.
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let bad_md_err = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_txt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new("forbidden for basic")),
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(bad_md_err.ipc_code(), "invalid_input");

    // Alice saves conflict copy #1 and #2 in the same UTC minute -> gets base & `-2` suffix!
    let copy1 = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_txt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert!(copy1.filename.starts_with("Quarterly_Plan (Conflict Copy "));
    assert!(copy1.filename.ends_with(").txt"));
    assert_eq!(copy1.key_wrapping_mode, "workspace_wrapped");
    assert_eq!(
        copy1.original_document_session_id,
        alice_txt.document.document_session_id
    );
    assert!(copy1.original_draft_preserved);

    let copy2 = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_txt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert!(copy2.filename.ends_with("-2).txt"));
    assert_ne!(copy2.resource_id, copy1.resource_id);
    assert_ne!(copy2.opaque_blob_id, copy1.opaque_blob_id);

    // Original local encrypted draft is preserved intact!
    let listed_drafts = list_recoverable_drafts_inner(
        &alice_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.clone()),
            resource_id: None,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .unwrap();
    assert!(
        listed_drafts
            .drafts
            .iter()
            .any(|d| d.resource_id == txt_res_id)
    );

    // Bob can open copy1 and sees Alice's exact text, while original still has Bob's text.
    let bob_opens_copy1 = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: copy1.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    match &bob_opens_copy1.buffer.content {
        EditableDocumentContent::Txt { text } => {
            assert_eq!(text, "ALICE_UNIQUE_COPY_TEXT_SECRET_193");
        }
        other => panic!("expected Txt, got {other:?}"),
    }

    // --- 1B. Markdown Wiki `.md` document (using `markdown_content` override) ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_created = wiki_create_page_inner(
        &alice_stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Architecture_Spec.md".to_owned(),
            initial_content: SecretText::new("# Baseline Spec\n"),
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
    let alice_wiki = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_copy = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_wiki.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new(
                "# ALICE_WIKI_COPY_HEADING\n\nPreserved markdown body.\n",
            )),
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert!(wiki_copy.filename.ends_with(").md"));
    let opened_wiki_copy = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_copy.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    match &opened_wiki_copy.buffer.content {
        EditableDocumentContent::Markdown { text } => {
            assert!(text.contains("ALICE_WIKI_COPY_HEADING"));
        }
        other => panic!("expected Markdown, got {other:?}"),
    }

    // --- 1C. Mock-LOK `.docx` document ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Board Deck".to_owned(),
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
    let alice_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: alice_lok.document.document_session_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'X'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    // Reject `markdown_content` for LOK session fail-closed!
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let lok_md_err = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_lok.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new("not allowed for LOK")),
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(lok_md_err.ipc_code(), "invalid_input");

    let lok_copy = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_lok.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert!(lok_copy.filename.ends_with(").docx"));
    assert!(lok_copy.plaintext_bytes > 0);

    // --- 1D. Restricted document copy MUST preserve restricted_device_envelopes ---
    let secret_file = tmp_dir.path().join("Executive_Comp.txt");
    fs::write(&secret_file, b"Restricted comp baseline.\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let restricted_up = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
        vec![secret_file],
    )
    .await
    .unwrap();
    let restricted_open = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: restricted_up.uploaded[0].resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let restricted_copy = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: restricted_open.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        restricted_copy.key_wrapping_mode,
        "restricted_device_envelopes"
    );
    assert_eq!(restricted_copy.wk_version, None);

    // Bob MUST NOT be able to decrypt Alice's restricted conflict copy!
    let bob_denied = bob_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: restricted_copy.resource_id.clone(),
            device_id: Some(bob.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await;
    assert!(bob_denied.is_err());

    assert_zero_plaintext_fragments_on_disk(
        h.sync_root.path(),
        &[
            "ALICE_UNIQUE_COPY_TEXT_SECRET_193",
            "ALICE_WIKI_COPY_HEADING",
            "Executive_Comp",
        ],
    );
    assert_zero_plaintext_fragments_on_disk(
        &alice.config_dir,
        &[
            "ALICE_UNIQUE_COPY_TEXT_SECRET_193",
            "ALICE_WIKI_COPY_HEADING",
        ],
    );
}

// ===========================================================================
// 2. Reload Latest across all 3 editors (same-key & remote key-rotation),
//    dirty = false, obsolete .vdraft deletion, LOK corrupt-OOXML no-zombie
// ===========================================================================
#[tokio::test]
async fn e2e_reload_document_session_all_editors_same_key_rotation_and_lok_corrupt_no_zombie() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_reload",
            "alice_reload@veil.test",
            "AliceReloadPw!2026",
            "dev_alice_reload_v3",
            "AliceReloadKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_reload",
            "bob_reload@veil.test",
            "BobReloadPw!2026",
            "dev_bob_reload_v3",
            "BobReloadKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Reload Conflict Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    // --- 2A. Basic `.txt` same-key conflict -> reload ---
    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Notes.txt");
    fs::write(&txt_file, b"Initial notes.\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let txt_res_id = uploaded.uploaded[0].resource_id.clone();

    let alice_doc = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_doc = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Alice edits & persists `.vdraft`; Bob saves same-key update.
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice stale local draft".to_owned(),
                },
            },
        )
        .unwrap();
    let draft_res = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: None,
            force: true,
        },
    )
    .await
    .unwrap();
    assert!(draft_res.saved);

    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob live updated basic content".to_owned(),
                },
            },
        )
        .unwrap();
    let bob_save = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_doc.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // Alice reloads latest -> dirty=false, draft_deleted=true, buffer matches Bob's save!
    let reloaded_basic = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(reloaded_basic.editor_kind, DraftEditorKind::Basic);
    assert!(!reloaded_basic.dirty);
    assert!(reloaded_basic.draft_deleted);
    assert_eq!(
        reloaded_basic.document.document_version,
        bob_save.document_version
    );
    let buf = reloaded_basic.editor_buffer.unwrap();
    assert!(!buf.dirty);
    match &buf.content {
        EditableDocumentContent::Txt { text } => {
            assert_eq!(text, "Bob live updated basic content");
        }
        other => panic!("expected Txt, got {other:?}"),
    }
    let drafts_after = list_recoverable_drafts_inner(
        &alice_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.clone()),
            resource_id: None,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .unwrap();
    assert!(
        drafts_after
            .drafts
            .iter()
            .all(|d| d.resource_id != txt_res_id)
    );

    // Subsequent edit & normal save by Alice succeeds cleanly on the reloaded session!
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice follow-up after reload".to_owned(),
                },
            },
        )
        .unwrap();
    let follow_up_save = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_doc.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        follow_up_save.document_version,
        bob_save.document_version + 1
    );

    // --- 2B. Markdown Wiki remote key-rotation conflict -> reload ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_created = wiki_create_page_inner(
        &alice_stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Runbook.md".to_owned(),
            initial_content: SecretText::new("# Initial Runbook\n"),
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
    let alice_wiki = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_wiki = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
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
                document_session_id: bob_wiki.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Bob Rotated Wiki Heading\n\nNew content.\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_wiki_rot = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_wiki.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(bob_wiki_rot.rotated);

    let reloaded_wiki = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_wiki.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(reloaded_wiki.editor_kind, DraftEditorKind::MarkdownWiki);
    assert!(!reloaded_wiki.dirty);
    assert_eq!(
        reloaded_wiki.document.opaque_blob_id,
        bob_wiki_rot.opaque_blob_id
    );
    assert_eq!(reloaded_wiki.document.key_version, bob_wiki_rot.key_version);
    let parsed_wiki = wiki_parse_active_document_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &ParseActiveWikiDocumentRequest {
            document_session_id: alice_wiki.document.document_session_id,
            expected_session_id: Some(alice_sid),
        },
    )
    .unwrap();
    assert_eq!(parsed_wiki.toc[0].text, "Bob Rotated Wiki Heading");

    // --- 2C. Mock-LOK `.docx` remote key-rotation conflict -> reload ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Contract".to_owned(),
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
    let alice_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_lok = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Alice types & saves local draft; Bob types & rotates key.
    let _ = alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: alice_lok.document.document_session_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'A'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice_stack
            .lok
            .is_document_dirty(alice_lok.document.document_session_id),
        Some(true)
    );
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_lok.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::RichOffice),
            markdown_content: None,
            force: true,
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
                document_session_id: bob_lok.document.document_session_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'B'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_lok_rot = bob_stack
        .lok
        .save_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: bob_lok.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(bob_lok_rot.rotated);

    let reloaded_lok = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_lok.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(reloaded_lok.editor_kind, DraftEditorKind::RichOffice);
    assert!(!reloaded_lok.dirty);
    assert!(reloaded_lok.draft_deleted);
    assert!(reloaded_lok.lok_session.is_some());
    assert_eq!(
        reloaded_lok.document.opaque_blob_id,
        bob_lok_rot.opaque_blob_id
    );
    assert_eq!(reloaded_lok.document.key_version, bob_lok_rot.key_version);
    assert_eq!(
        alice_stack
            .lok
            .is_document_dirty(alice_lok.document.document_session_id),
        Some(false)
    );

    // --- 2D(a). Validly AEAD-sealed corrupt (`NOT_A_VALID_OOXML_ZIP`) and empty (`""`) remote
    // payloads passed directly through `reload_document_session_inner` on a live active dirty LOK
    // session MUST fail closed during host-side pre-validation (`invalid_input`), leaving Alice's
    // live LOK worker active, dirty, and untouched at its prior version. ---
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let corrupt_target = create_office_document_inner(
        &bob_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "CorruptReloadTarget".to_owned(),
            format: OfficeDocumentFormat::Docx,
            passphrase: None,
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    let alice_corrupt_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(corrupt_target.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let corrupt_lok_doc_id = alice_corrupt_lok.document.document_session_id;
    let orig_ver = alice_corrupt_lok.document.document_version;
    alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: corrupt_lok_doc_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'A'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    assert!(alice_stack.lok.is_document_active(corrupt_lok_doc_id));
    assert_eq!(
        alice_stack.lok.is_document_dirty(corrupt_lok_doc_id),
        Some(true)
    );

    for bad_payload in [b"NOT_A_VALID_OOXML_ZIP".as_slice(), b"".as_slice()] {
        h.overwrite_remote_team_pool_blob_payload(
            &bob,
            &ws_id,
            &corrupt_target.resource_id,
            bad_payload,
        )
        .await;
        let bad_reload_err = reload_document_session_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.editor_io,
            &alice_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: corrupt_lok_doc_id,
                expected_session_id: Some(alice_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            bad_reload_err.ipc_code(),
            "invalid_input",
            "corrupt/empty remote OOXML payload must fail closed with invalid_input"
        );
        assert!(
            alice_stack.lok.is_document_active(corrupt_lok_doc_id),
            "pre-validation failure MUST leave live LOK worker alive and uncorrupted"
        );
        assert_eq!(
            alice_stack.lok.is_document_dirty(corrupt_lok_doc_id),
            Some(true),
            "pre-validation failure MUST preserve Alice's unsaved edits"
        );
        assert_eq!(
            alice_stack
                .state
                .document_session_summary(corrupt_lok_doc_id)
                .unwrap()
                .1
                .document_version,
            orig_ver
        );
    }

    // --- 2D(b). Genuine mid-reload LOK failure via `TripDisplayProtectionOnEventSink` firing
    // inside `lok_bridge.reload_live_document_bytes` MUST deterministically reap the LOK worker
    // and close the document session with ZERO manual `force_kill_document` calls. ---
    let z_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let z_dp = Arc::new(
        DisplayProtectionManager::with_protector(
            DisplayProtectionConfig {
                mode: DisplayCaptureMode::MonitorOnly,
                enforcement: DisplayProtectionEnforcement::StrictFailClosed,
                host_platform: "windows".to_owned(),
            },
            z_protector.clone(),
        )
        .unwrap(),
    );
    z_dp.protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();

    let z_stack = h.build_desktop_stack(&alice.config_dir);
    z_stack.state.attach_display_protection(Arc::clone(&z_dp));
    let z_sid = h.login_desktop(&z_stack.state, &alice, true).await;
    let z_lok = z_stack
        .lok
        .open_document(
            &z_stack.state,
            &z_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(z_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let z_doc_id = z_lok.document.document_session_id;
    assert!(z_stack.lok.is_document_active(z_doc_id));

    let trip_sink = TripDisplayProtectionOnEventSink {
        protector: Arc::clone(&z_protector),
        dp_mgr: Arc::clone(&z_dp),
        tripped: AtomicBool::new(false),
    };
    let z_err = reload_document_session_inner(
        &z_stack.state,
        &z_stack.editor,
        &z_stack.editor_io,
        &z_stack.lok,
        &trip_sink,
        ReloadDocumentSessionRequest {
            document_session_id: z_doc_id,
            expected_session_id: Some(z_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        trip_sink.tripped.load(Ordering::SeqCst),
        "TripDisplayProtectionOnEventSink MUST have fired inside reload_live_document_bytes"
    );
    assert_eq!(z_err.ipc_code(), "security_policy_violation");
    assert!(
        !z_stack.lok.is_document_active(z_doc_id),
        "reload_document_session_inner MUST deterministically reap LOK worker on mid-reload abort (ZERO zombie ActiveLokSession)"
    );
    assert!(
        z_stack.state.document_session_summary(z_doc_id).is_err(),
        "aborted post-reload document session MUST be closed and purged"
    );
}

// ===========================================================================
// 3. Force Overwrite Branch B (IfMatch) across all 3 editors + 3rd-writer race
// ===========================================================================
#[tokio::test]
async fn e2e_force_overwrite_branch_b_all_editors_and_third_writer_race() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_ow_b",
            "alice_ow_b@veil.test",
            "AliceOwBPw!2026",
            "dev_alice_ow_b_v3",
            "AliceOwBKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_ow_b",
            "bob_ow_b@veil.test",
            "BobOwBPw!2026",
            "dev_bob_ow_b_v3",
            "BobOwBKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Overwrite Branch B Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    // --- 3A. Basic `.txt` Branch B overwrite + draft deletion ---
    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Checklist.txt");
    fs::write(&txt_file, b"v1 checklist\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let txt_res_id = uploaded.uploaded[0].resource_id.clone();

    let alice_doc = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_doc = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Bob saves TWICE (v1 -> v2 -> v3) to prove monotonic next_version = max(1, 3) + 1 = 4!
    for rev_text in ["Bob edit 1", "Bob edit 2"] {
        let _ = bob_stack
            .editor
            .apply_edit(
                &bob_stack.state,
                EditorApplyEditRequest {
                    document_session_id: bob_doc.document.document_session_id,
                    operation: EditorEditOperation::ReplaceText {
                        text: rev_text.to_owned(),
                    },
                },
            )
            .unwrap();
        let _ = bob_stack
            .editor_io
            .save_document(
                &bob_stack.state,
                &bob_stack.editor,
                EditorSaveDocumentRequest {
                    document_session_id: bob_doc.document.document_session_id,
                    passphrase: None,
                    device_id: Some(bob.device_id.clone()),
                    expected_session_id: Some(bob_sid),
                    rotate_key: false,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap();
    }

    // Alice edits & persists draft.
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice confirmed force overwrite Branch B".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: None,
            force: true,
        },
    )
    .await
    .unwrap();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let ow_resp = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(ow_resp.overwrite_branch, "in_place_if_match");
    assert!(!ow_resp.rotated);
    assert!(ow_resp.draft_deleted);
    assert_eq!(ow_resp.document_version, 4);

    // Bob reopens and confirms Alice's overwritten plaintext is live.
    let bob_verify = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    match &bob_verify.buffer.content {
        EditableDocumentContent::Txt { text } => {
            assert_eq!(text, "Alice confirmed force overwrite Branch B");
        }
        other => panic!("expected Txt, got {other:?}"),
    }

    // --- 3B. Markdown Wiki Branch B overwrite ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_created = wiki_create_page_inner(
        &alice_stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Policy.md".to_owned(),
            initial_content: SecretText::new("# Policy v1\n"),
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
    let alice_wiki = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_wiki = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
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
                document_session_id: bob_wiki.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Bob Policy v2\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_wiki.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_ow = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_wiki.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new("# Alice Overwritten Policy v3\n")),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(wiki_ow.overwrite_branch, "in_place_if_match");
    assert_eq!(wiki_ow.document_version, 3);

    // --- 3C. Mock-LOK `.docx` Branch B overwrite ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Budget".to_owned(),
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
    let alice_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_lok = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: true,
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
                document_session_id: bob_lok.document.document_session_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'Z'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    let _ = bob_stack
        .lok
        .save_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: bob_lok.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    let _ = alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: alice_lok.document.document_session_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'Q'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice_stack
            .lok
            .is_document_dirty(alice_lok.document.document_session_id),
        Some(true)
    );
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let lok_ow = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_lok.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(lok_ow.overwrite_branch, "in_place_if_match");
    assert_eq!(
        alice_stack
            .lok
            .is_document_dirty(alice_lok.document.document_session_id),
        Some(false)
    );

    // --- 3D. Third-writer race in Branch B cleanly returns `storage_conflict` ---
    let bob_race_open = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let race_armed = Arc::new(AtomicBool::new(false));
    let race_fired = Arc::new(AtomicBool::new(false));
    let bob_race_state = Arc::clone(&bob_stack.state);
    let bob_race_editor = Arc::clone(&bob_stack.editor);
    let bob_race_io = Arc::clone(&bob_stack.editor_io);
    let bob_race_doc_id = bob_race_open.document.document_session_id;
    let bob_race_dev = bob.device_id.clone();

    let upstream_url = h.server_url.clone();
    let proxy_client = Client::new();
    let armed_clone = Arc::clone(&race_armed);
    let fired_clone = Arc::clone(&race_fired);
    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream_url = upstream_url.clone();
        let proxy_client = proxy_client.clone();
        let armed = Arc::clone(&armed_clone);
        let fired = Arc::clone(&fired_clone);
        let b_state = Arc::clone(&bob_race_state);
        let b_ed = Arc::clone(&bob_race_editor);
        let b_io = Arc::clone(&bob_race_io);
        let b_dev = bob_race_dev.clone();
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", axum::http::uri::PathAndQuery::as_str)
                .to_owned();
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();

            let is_manifest_retrieve = path_and_query == "/v1/keys/envelopes/retrieve"
                && body_bytes
                    .windows(b"res_workspace_manifest".len())
                    .any(|w| w == b"res_workspace_manifest");
            if is_manifest_retrieve
                && armed.load(Ordering::SeqCst)
                && !fired.swap(true, Ordering::SeqCst)
            {
                let _ = b_ed
                    .apply_edit(
                        &b_state,
                        EditorApplyEditRequest {
                            document_session_id: bob_race_doc_id,
                            operation: EditorEditOperation::ReplaceText {
                                text: "Bob THIRD concurrent save winning the race".to_owned(),
                            },
                        },
                    )
                    .unwrap();
                let _ = b_io
                    .save_document(
                        &b_state,
                        &b_ed,
                        EditorSaveDocumentRequest {
                            document_session_id: bob_race_doc_id,
                            passphrase: None,
                            device_id: Some(b_dev),
                            expected_session_id: Some(bob_sid),
                            rotate_key: false,
                            cipher_suite: None,
                            additional_recipient_users: Vec::new(),
                            close_after_save: false,
                        },
                    )
                    .await
                    .unwrap();
            }

            let target = format!("{upstream_url}{path_and_query}");
            let mut out = proxy_client.request(method, target).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    out = out.header(k, v);
                }
            }
            let upstream_resp = out.send().await.unwrap();
            let status = upstream_resp.status();
            let resp_headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder
                .body(axum::body::Body::from(resp_bytes))
                .unwrap()
                .into_response()
        }
    }));

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let alice_race_stack =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{proxy_addr}"));
    let alice_race_sid = h.login_desktop(&alice_race_stack.state, &alice, true).await;
    let alice_race_doc = alice_race_stack
        .editor_io
        .open_editable_document(
            &alice_race_stack.state,
            &alice_race_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_race_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = alice_race_stack
        .editor
        .apply_edit(
            &alice_race_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_race_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice losing 3rd-writer race".to_owned(),
                },
            },
        )
        .unwrap();

    h.refresh_step_up(&alice_race_stack.state, &alice).await;
    race_armed.store(true, Ordering::SeqCst);
    let race_err = force_overwrite_document_session_inner(
        &alice_race_stack.state,
        &alice_race_stack.editor,
        &alice_race_stack.editor_io,
        &alice_race_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_race_doc.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_race_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(race_fired.load(Ordering::SeqCst));
    assert_eq!(race_err.ipc_code(), "storage_conflict");

    // Verify Bob's 3rd save was NOT clobbered!
    let bob_recheck = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id,
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    match &bob_recheck.buffer.content {
        EditableDocumentContent::Txt { text } => {
            assert_eq!(text, "Bob THIRD concurrent save winning the race");
        }
        other => panic!("expected Txt, got {other:?}"),
    }
}

// ===========================================================================
// 4. Force Overwrite Branch A: Remote key_version rotation AND wk_version advance
// ===========================================================================
#[tokio::test]
async fn e2e_force_overwrite_branch_a_remote_key_rotation_and_wk_version_advance() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_ow_a",
            "alice_ow_a@veil.test",
            "AliceOwAPw!2026",
            "dev_alice_ow_a_v3",
            "AliceOwAKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_ow_a",
            "bob_ow_a@veil.test",
            "BobOwAPw!2026",
            "dev_bob_ow_a_v3",
            "BobOwAKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Overwrite Branch A Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Strategy.txt");
    fs::write(&txt_file, b"Strategy v1\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let res_id = uploaded.uploaded[0].resource_id.clone();

    let alice_doc = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_doc = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // --- 4A. Bob performs a key-rotating save (`key_version` 1 -> 2, new blob ID) ---
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Bob rotated key_v2".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_rot = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_doc.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_rot.key_version, 2);

    // Alice edits & persists draft, then calls force_overwrite -> MUST take Branch A!
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice Branch A overwrite after key rotation".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: None,
            force: true,
        },
    )
    .await
    .unwrap();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let ow_a = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(ow_a.overwrite_branch, "key_rotation");
    assert!(ow_a.rotated);
    assert_eq!(ow_a.previous_key_version, 2);
    assert_eq!(ow_a.key_version, 3);
    assert_eq!(ow_a.previous_opaque_blob_id, bob_rot.opaque_blob_id);
    assert_ne!(ow_a.opaque_blob_id, bob_rot.opaque_blob_id);
    assert!(ow_a.manifest_revision.is_some());
    assert!(ow_a.draft_deleted);

    // Old superseded blob from Bob's rotation MUST have been deleted after commit!
    let all_blobs = h.list_all_vblobs();
    assert!(
        !all_blobs.contains(&bob_rot.opaque_blob_id),
        "superseded old blob must be deleted after Branch A commit"
    );
    assert!(all_blobs.contains(&ow_a.opaque_blob_id));

    // --- 4B. Workspace `wk_version` advances (1 -> 2) -> Branch A lazily re-wraps under WKEK v2 ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wkek_rot = rotate_workspace_wkek_inner(
        &alice_stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            require_pq: true,
            confirm_revoked_signer: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(wkek_rot.new_wk_version, 2);

    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_doc.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice Branch A overwrite after WKEK v2 rotation".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let ow_wk = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(ow_wk.overwrite_branch, "key_rotation");
    assert!(ow_wk.rotated);
    assert_eq!(ow_wk.wk_version, Some(2));
    assert_eq!(ow_wk.key_version, 4);

    // Bob reopens and reads Alice's latest WKEK v2 overwritten content!
    let bob_reads_final = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    match &bob_reads_final.buffer.content {
        EditableDocumentContent::Txt { text } => {
            assert_eq!(text, "Alice Branch A overwrite after WKEK v2 rotation");
        }
        other => panic!("expected Txt, got {other:?}"),
    }
}

// ===========================================================================
// 5. Security Negative Cases & WKEK_EPOCH_STALE Fail-Closed + Zero Orphan Blobs
// ===========================================================================
#[tokio::test]
async fn e2e_security_negative_cases_and_wkek_epoch_stale_fail_closed_rollback() {
    let h = ConflictE2eHarness::spawn().await;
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
    let bob = h
        .provision_user(
            "bob_sec",
            "bob_sec@veil.test",
            "BobSecPw!2026",
            "dev_bob_sec_v3",
            "BobSecKs!2026",
        )
        .await;
    let viewer = h
        .provision_user(
            "viewer_sec",
            "viewer_sec@veil.test",
            "ViewerSecPw!2026",
            "dev_viewer_sec_v3",
            "ViewerSecKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Security Conflict Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &viewer, "viewer")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let viewer_stack = h.build_desktop_stack(&viewer.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    let viewer_sid = h.login_desktop(&viewer_stack.state, &viewer, true).await;

    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Sensitive.txt");
    fs::write(&txt_file, b"Initial sensitive doc\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let uploaded = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let res_id = uploaded.uploaded[0].resource_id.clone();

    let alice_doc = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // 5.1 `confirm_overwrite: false` -> immediate fail-closed `invalid_input`
    let err_no_confirm = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            confirm_overwrite: false,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_no_confirm.ipc_code(), "invalid_input");

    // 5.2 `expected_session_id` mismatch across ALL 3 commands -> `session_locked`
    let wrong_sid = Uuid::new_v4();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    assert_eq!(
        save_document_as_copy_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: alice_doc.document.document_session_id,
                expected_session_id: Some(wrong_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "session_locked"
    );
    assert_eq!(
        reload_document_session_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.editor_io,
            &alice_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: alice_doc.document.document_session_id,
                expected_session_id: Some(wrong_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "session_locked"
    );
    assert_eq!(
        force_overwrite_document_session_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.editor_io,
            &alice_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: alice_doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(wrong_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "session_locked"
    );

    // 5.3 Expired TOTP step-up -> `totp_required` on `save_document_as_copy` & `force_overwrite`,
    // and server `403 TOTP_STEP_UP_EXPIRED` (NOT `capability_denied`) on `reload_document_session`
    // with automatic recovery after `refresh_step_up`.
    h.clock.advance_secs(360); // > step_up_ttl_secs (300)
    assert_eq!(
        save_document_as_copy_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: alice_doc.document.document_session_id,
                expected_session_id: Some(alice_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "totp_required"
    );
    assert_eq!(
        force_overwrite_document_session_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.editor_io,
            &alice_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: alice_doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(alice_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "totp_required"
    );
    let reload_expired_stepup_err = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        reload_expired_stepup_err.ipc_code(),
        "TOTP_STEP_UP_EXPIRED",
        "reload_document_session MUST preserve server 403 TOTP_STEP_UP_EXPIRED verbatim (NOT capability_denied)"
    );
    assert!(matches!(
        reload_expired_stepup_err,
        DesktopError::Server { status: 403, .. }
    ));

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let recovered_reload = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert!(!recovered_reload.dirty);

    // 5.4 ViewOnly capability -> `capability_denied` across ALL 3 commands (including reload!)
    h.refresh_step_up(&viewer_stack.state, &viewer).await;
    let viewer_doc = viewer_stack
        .state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: Some(viewer.device_id.clone()),
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(
        save_document_as_copy_inner(
            &viewer_stack.state,
            &viewer_stack.editor,
            &viewer_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: viewer_doc.document_session_id,
                expected_session_id: Some(viewer_sid),
                device_id: Some(viewer.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "capability_denied"
    );
    assert_eq!(
        reload_document_session_inner(
            &viewer_stack.state,
            &viewer_stack.editor,
            &viewer_stack.editor_io,
            &viewer_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: viewer_doc.document_session_id,
                expected_session_id: Some(viewer_sid),
                device_id: Some(viewer.device_id.clone()),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "capability_denied"
    );
    assert_eq!(
        force_overwrite_document_session_inner(
            &viewer_stack.state,
            &viewer_stack.editor,
            &viewer_stack.editor_io,
            &viewer_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: viewer_doc.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(viewer_sid),
                device_id: Some(viewer.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "capability_denied"
    );

    // 5.5 Locked vault -> `vault_locked`
    let locked_stack = h.build_desktop_stack(&alice.config_dir);
    let locked_sid = h.login_desktop(&locked_stack.state, &alice, false).await;
    let locked_doc = locked_stack
        .editor_io
        .open_editable_document(
            &locked_stack.state,
            &locked_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: Some(SecretText::new(alice.passphrase.clone())),
                expected_session_id: Some(locked_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&locked_stack.state, &alice).await;
    assert_eq!(
        save_document_as_copy_inner(
            &locked_stack.state,
            &locked_stack.editor,
            &locked_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: locked_doc.document.document_session_id,
                expected_session_id: Some(locked_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "vault_locked"
    );
    assert_eq!(
        reload_document_session_inner(
            &locked_stack.state,
            &locked_stack.editor,
            &locked_stack.editor_io,
            &locked_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: locked_doc.document.document_session_id,
                expected_session_id: Some(locked_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "vault_locked"
    );
    assert_eq!(
        force_overwrite_document_session_inner(
            &locked_stack.state,
            &locked_stack.editor,
            &locked_stack.editor_io,
            &locked_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: locked_doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(locked_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "vault_locked"
    );

    // 5.6 Display-protection failure -> `security_policy_violation` across ALL 3 commands
    let mock_protector = Arc::new(MockDisplayCaptureProtector::new_verified());
    let display_protection = Arc::new(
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
    display_protection
        .protect_synthetic("main", "win32", "window_created", Ok(()))
        .unwrap();
    let dp_stack = h.build_desktop_stack(&alice.config_dir);
    dp_stack
        .state
        .attach_display_protection(Arc::clone(&display_protection));
    let dp_sid = h.login_desktop(&dp_stack.state, &alice, true).await;
    let dp_doc = dp_stack
        .editor_io
        .open_editable_document(
            &dp_stack.state,
            &dp_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(dp_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    mock_protector.queue_query_result(Ok(DisplayCaptureStatus::Unprotected));
    assert!(matches!(
        display_protection.verify_synthetic_query("main", "win32", "periodic_audit"),
        Err(DesktopError::SecurityPolicyViolation(_))
    ));
    assert_eq!(
        save_document_as_copy_inner(
            &dp_stack.state,
            &dp_stack.editor,
            &dp_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: dp_doc.document.document_session_id,
                expected_session_id: Some(dp_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "security_policy_violation"
    );
    assert_eq!(
        reload_document_session_inner(
            &dp_stack.state,
            &dp_stack.editor,
            &dp_stack.editor_io,
            &dp_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: dp_doc.document.document_session_id,
                expected_session_id: Some(dp_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "security_policy_violation"
    );
    assert_eq!(
        force_overwrite_document_session_inner(
            &dp_stack.state,
            &dp_stack.editor,
            &dp_stack.editor_io,
            &dp_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: dp_doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(dp_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        "security_policy_violation"
    );

    // 5.7 `WKEK_EPOCH_STALE` fail-closed + ZERO orphan blobs on disk!
    h.enroll_extra_device(&bob, "dev_bob_sec_2", "BobSec2Ks!2026")
        .await;
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = rotate_workspace_wkek_inner(
        &alice_stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            require_pq: true,
            confirm_revoked_signer: None,
        },
    )
    .await
    .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = revoke_account_device_inner(
        &bob_stack.state,
        RevokeAccountDeviceRequest {
            device_id: "dev_bob_sec_2".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    let blobs_before_stale = h.list_all_vblobs();
    h.refresh_step_up(&alice_stack.state, &alice).await;

    let copy_stale_err = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_doc.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(copy_stale_err.ipc_code(), "WKEK_EPOCH_STALE");
    assert!(matches!(
        copy_stale_err,
        DesktopError::Server { status: 409, .. }
    ));

    let ow_stale_err = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_doc.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(ow_stale_err.ipc_code(), "WKEK_EPOCH_STALE");
    assert!(matches!(
        ow_stale_err,
        DesktopError::Server { status: 409, .. }
    ));
    assert_eq!(
        h.list_all_vblobs(),
        blobs_before_stale,
        "fail-closed WKEK_EPOCH_STALE must leave ZERO orphan blobs on disk"
    );

    // 5.8 Post-staging server 409 WKEK_EPOCH_STALE rejection rolls back staged `.vblob` cleanly!
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = rotate_workspace_wkek_inner(
        &alice_stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            require_pq: true,
            confirm_revoked_signer: None,
        },
    )
    .await
    .unwrap();

    let inject_409_hit = Arc::new(AtomicBool::new(false));
    let hit_clone = Arc::clone(&inject_409_hit);
    let upstream_url = h.server_url.clone();
    let proxy_client = Client::new();
    let reject_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream_url = upstream_url.clone();
        let proxy_client = proxy_client.clone();
        let hit = Arc::clone(&hit_clone);
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", axum::http::uri::PathAndQuery::as_str)
                .to_owned();
            if method == axum::http::Method::POST
                && path_and_query.starts_with("/v1/workspaces/")
                && path_and_query.ends_with("/envelopes")
            {
                hit.store(true, Ordering::SeqCst);
                let body = Bytes::from_static(
                    br#"{"error":{"code":"WKEK_EPOCH_STALE","message":"injected stale wk epoch on register"}}"#,
                );
                return AxumResponse::builder()
                    .status(AxumStatusCode::CONFLICT)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
                    .into_response();
            }
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let target = format!("{upstream_url}{path_and_query}");
            let mut out = proxy_client.request(method, target).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    out = out.header(k, v);
                }
            }
            let upstream_resp = out.send().await.unwrap();
            let status = upstream_resp.status();
            let resp_headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder
                .body(axum::body::Body::from(resp_bytes))
                .unwrap()
                .into_response()
        }
    }));

    let reject_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let reject_addr = reject_listener.local_addr().unwrap();
    let _reject_task = tokio::spawn(async move {
        let _ = axum::serve(reject_listener, reject_router).await;
    });

    let rb_stack =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{reject_addr}"));
    let rb_sid = h.login_desktop(&rb_stack.state, &alice, true).await;
    let rb_doc = rb_stack
        .editor_io
        .open_editable_document(
            &rb_stack.state,
            &rb_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(rb_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    let blobs_before_rb = h.list_all_vblobs();
    h.refresh_step_up(&rb_stack.state, &alice).await;
    let rb_err = save_document_as_copy_inner(
        &rb_stack.state,
        &rb_stack.editor,
        &rb_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: rb_doc.document.document_session_id,
            expected_session_id: Some(rb_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert!(inject_409_hit.load(Ordering::SeqCst));
    assert_eq!(rb_err.ipc_code(), "WKEK_EPOCH_STALE");
    assert_eq!(
        h.list_all_vblobs(),
        blobs_before_rb,
        "4xx server rejection MUST roll back uncommitted staged .vblob leaving ZERO orphans"
    );
}

// ===========================================================================
// 6. Mandatory `#44` Watermark Reload (`STRICT-WM-V1 -> STRICT-WM-V2`) for Basic & LOK
//    + `false -> true` Escalation Fail-Closed Reap on `/v1/auth/me` 500
// ===========================================================================
#[tokio::test]
async fn e2e_reload_watermarked_document_updates_claim_and_label_for_basic_and_lok() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_wm",
            "alice_wm@veil.test",
            "AliceWmPw!2026",
            "dev_alice_wm_v3",
            "AliceWmKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_wm",
            "bob_wm@veil.test",
            "BobWmPw!2026",
            "dev_bob_wm_v3",
            "BobWmKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Watermark Reload Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let mut wm_rule = h
        .install_workspace_watermark_rule(&ws_id, &alice.user_id, "STRICT-WM-V1")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    let tmp_dir = tempfile::tempdir().unwrap();
    let txt_file = tmp_dir.path().join("Watermarked.txt");
    fs::write(&txt_file, b"Initial watermarked text\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_txt = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![txt_file],
    )
    .await
    .unwrap();
    let txt_res_id = up_txt.uploaded[0].resource_id.clone();

    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Watermarked".to_owned(),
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

    // Alice opens BOTH `Watermarked.txt` (Basic) and `Watermarked.docx` (LOK) under STRICT-WM-V1.
    let alice_txt = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let alice_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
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

    let old_txt_claim = alice_txt.document.claim_id;
    let old_lok_claim = alice_lok.document.claim_id;
    assert!(alice_txt.document.watermark_required);
    assert_eq!(
        alice_txt.document.watermark_label.as_deref(),
        Some("STRICT-WM-V1")
    );
    assert!(alice_lok.document.watermark_required);
    assert_eq!(
        alice_lok.document.watermark_label.as_deref(),
        Some("STRICT-WM-V1")
    );

    // Bob concurrently edits & saves both documents.
    let bob_txt = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: txt_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: false,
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
                    text: "Bob updated watermarked text V2\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_txt.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    let bob_lok = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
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
    bob_stack
        .lok
        .post_key(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: bob_lok.document.document_session_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'W'),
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
                document_session_id: bob_lok.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // Admin updates workspace watermark policy label in-place to STRICT-WM-V2.
    h.update_workspace_watermark_label(&mut wm_rule, "STRICT-WM-V2")
        .await;

    // 6A. Basic reload -> new claim_id, updated watermark label, AND post-reload apply_edit + save_document SUCCEED!
    let reloaded_txt = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_txt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_ne!(reloaded_txt.document.claim_id, old_txt_claim);
    assert!(reloaded_txt.document.watermark_required);
    assert_eq!(
        reloaded_txt.document.watermark_label.as_deref(),
        Some("STRICT-WM-V2")
    );
    let txt_spec = reloaded_txt.watermark_spec.as_ref().unwrap();
    assert_eq!(txt_spec.claim_id, reloaded_txt.document.claim_id);
    assert!(txt_spec.watermark_required);
    assert_eq!(txt_spec.watermark_label.as_deref(), Some("STRICT-WM-V2"));
    assert!(txt_spec.server_verified);

    let post_txt_edit = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_txt.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice post-reload edit V2\n".to_owned(),
                },
            },
        )
        .unwrap();
    assert!(post_txt_edit.dirty);
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_txt.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // 6B. LOK reload -> new claim_id, updated watermark label on BOTH top-level & lok_session,
    //     AND post-reload post_key + lok.save_document SUCCEED!
    let reloaded_lok = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_lok.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_ne!(reloaded_lok.document.claim_id, old_lok_claim);
    assert!(reloaded_lok.document.watermark_required);
    assert_eq!(
        reloaded_lok.document.watermark_label.as_deref(),
        Some("STRICT-WM-V2")
    );
    let lok_spec = reloaded_lok.watermark_spec.as_ref().unwrap();
    let nested_lok_spec = &reloaded_lok.lok_session.as_ref().unwrap().watermark_spec;
    for spec in [lok_spec, nested_lok_spec] {
        assert_eq!(spec.claim_id, reloaded_lok.document.claim_id);
        assert!(spec.watermark_required);
        assert_eq!(spec.watermark_label.as_deref(), Some("STRICT-WM-V2"));
        assert!(spec.server_verified);
    }

    alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: alice_lok.document.document_session_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'Z'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .lok
        .save_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: alice_lok.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // 6C. Watermark policy escalation (`false -> true`) + fault-injected `500` on `GET /v1/auth/me`
    //     during `reload_document_session_inner` MUST fail closed BEFORE swapping LOK and MUST
    //     deterministically reap the LOK worker + close the document session with ZERO manual kill.
    let esc_ws_id = h
        .create_workspace(&mut admin, &alice, "Watermark Escalation Workspace")
        .await;
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let esc_docx = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: esc_ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Escalated".to_owned(),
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

    let fail_auth_me = Arc::new(AtomicBool::new(false));
    let fail_auth_me_clone = Arc::clone(&fail_auth_me);
    let upstream_url = h.server_url.clone();
    let proxy_client = Client::new();
    let esc_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream_url = upstream_url.clone();
        let proxy_client = proxy_client.clone();
        let fail_flag = Arc::clone(&fail_auth_me_clone);
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", axum::http::uri::PathAndQuery::as_str)
                .to_owned();
            if method == axum::http::Method::GET
                && path_and_query == "/v1/auth/me"
                && fail_flag.load(Ordering::SeqCst)
            {
                let body = Bytes::from_static(
                    br#"{"error":{"code":"INTERNAL_ERROR","message":"injected auth/me outage"}}"#,
                );
                return AxumResponse::builder()
                    .status(AxumStatusCode::INTERNAL_SERVER_ERROR)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
                    .into_response();
            }
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let target = format!("{upstream_url}{path_and_query}");
            let mut out = proxy_client.request(method, target).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    out = out.header(k, v);
                }
            }
            let upstream_resp = out.send().await.unwrap();
            let status = upstream_resp.status();
            let resp_headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder
                .body(axum::body::Body::from(resp_bytes))
                .unwrap()
                .into_response()
        }
    }));
    let esc_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let esc_addr = esc_listener.local_addr().unwrap();
    let _esc_task = tokio::spawn(async move {
        let _ = axum::serve(esc_listener, esc_router).await;
    });

    let esc_stack =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{esc_addr}"));
    let esc_sid = h.login_desktop(&esc_stack.state, &alice, true).await;
    let esc_lok = esc_stack
        .lok
        .open_document(
            &esc_stack.state,
            &esc_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(esc_ws_id.clone()),
                resource_id: Some(esc_docx.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(esc_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let esc_doc_id = esc_lok.document.document_session_id;
    assert!(!esc_lok.document.watermark_required);
    assert!(esc_stack.lok.is_document_active(esc_doc_id));

    // Escalate workspace policy to mandatory watermark (`false -> true`) and inject `/v1/auth/me` 500.
    let _ = h
        .install_workspace_watermark_rule(&esc_ws_id, &alice.user_id, "ESCALATED-WM")
        .await;
    fail_auth_me.store(true, Ordering::SeqCst);

    let pre_reload_claim_id = esc_lok.document.claim_id;
    let esc_err = reload_document_session_inner(
        &esc_stack.state,
        &esc_stack.editor,
        &esc_stack.editor_io,
        &esc_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: esc_doc_id,
            expected_session_id: Some(esc_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(esc_err, DesktopError::Server { status: 500, .. }),
        "mandatory watermark escalation with /v1/auth/me 500 must fail closed, got: {esc_err:?}"
    );
    // H-3: Because `#44` watermark pre-verification now runs strictly BEFORE Phase 2A commit,
    // a transient `/v1/auth/me` 500 aborts cleanly pre-commit without destroying the live LOK
    // worker or mutating `ActiveDocumentSession`, and retrying once `/v1/auth/me` recovers succeeds.
    assert!(
        esc_stack.lok.is_document_active(esc_doc_id),
        "H-3: transient /v1/auth/me 500 must abort pre-commit without killing LOK worker"
    );
    let (_, intact_summary) = esc_stack
        .state
        .document_session_summary(esc_doc_id)
        .unwrap();
    assert_eq!(intact_summary.claim_id, pre_reload_claim_id);
    assert!(!intact_summary.watermark_required);

    // Recover `/v1/auth/me` and verify retry succeeds cleanly with escalated watermark policy.
    fail_auth_me.store(false, Ordering::SeqCst);
    let esc_recovered = reload_document_session_inner(
        &esc_stack.state,
        &esc_stack.editor,
        &esc_stack.editor_io,
        &esc_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: esc_doc_id,
            expected_session_id: Some(esc_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert!(esc_recovered.document.watermark_required);
    assert_eq!(
        esc_recovered.document.watermark_label.as_deref(),
        Some("ESCALATED-WM")
    );
}

// ===========================================================================
// 7. Server HTTP 403 Error Code Preservation (`DPOP_*`, `TOTP_*`, `ACCOUNT_*`)
//    vs Allowlisted Capability Denial Mapping Across All 3 Commands
// ===========================================================================
#[tokio::test]
async fn e2e_server_403_dpop_totp_account_codes_preserved_verbatim_across_all_three_commands() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_403",
            "alice_403@veil.test",
            "Alice403Pw!2026",
            "dev_alice_403_v3",
            "Alice403Ks!2026",
        )
        .await;
    let ws_id = h
        .create_workspace(&mut admin, &alice, "403 Preservation Workspace")
        .await;

    let setup_stack = h.build_desktop_stack(&alice.config_dir);
    let setup_sid = h.login_desktop(&setup_stack.state, &alice, true).await;
    let tmp_dir = tempfile::tempdir().unwrap();
    let doc_file = tmp_dir.path().join("PolicyTarget.txt");
    fs::write(&doc_file, b"Initial content\n").unwrap();
    h.refresh_step_up(&setup_stack.state, &alice).await;
    let up = upload_workspace_files_from_paths_inner(
        &setup_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(setup_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![doc_file],
    )
    .await
    .unwrap();
    let res_id = up.uploaded[0].resource_id.clone();

    let injected_403_code: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    let injected_clone = Arc::clone(&injected_403_code);
    let upstream_url = h.server_url.clone();
    let proxy_client = Client::new();
    let router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream_url = upstream_url.clone();
        let proxy_client = proxy_client.clone();
        let injected = Arc::clone(&injected_clone);
        async move {
            let method = req.method().clone();
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", axum::http::uri::PathAndQuery::as_str)
                .to_owned();
            if method == axum::http::Method::POST
                && path_and_query == "/v1/keys/envelopes/retrieve"
                && let Some(code) = *injected.lock().unwrap()
            {
                let payload = json!({
                    "error": {
                        "code": code,
                        "message": format!("injected 403 {code}")
                    }
                })
                .to_string();
                return AxumResponse::builder()
                    .status(AxumStatusCode::FORBIDDEN)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(payload))
                    .unwrap()
                    .into_response();
            }
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let target = format!("{upstream_url}{path_and_query}");
            let mut out = proxy_client.request(method, target).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    out = out.header(k, v);
                }
            }
            let upstream_resp = out.send().await.unwrap();
            let status = upstream_resp.status();
            let resp_headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder
                .body(axum::body::Body::from(resp_bytes))
                .unwrap()
                .into_response()
        }
    }));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let _task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let proxy_stack =
        h.build_desktop_stack_with_server_url(&alice.config_dir, &format!("http://{addr}"));
    let proxy_sid = h.login_desktop(&proxy_stack.state, &alice, true).await;
    let doc = proxy_stack
        .editor_io
        .open_editable_document(
            &proxy_stack.state,
            &proxy_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id,
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(proxy_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&proxy_stack.state, &alice).await;

    for code in [
        "DPOP_DEVICE_REVOKED",
        "DPOP_SESSION_DEVICE_MISMATCH",
        "TOTP_STEP_UP_EXPIRED",
        "TOTP_ENROLLMENT_REQUIRED",
        "ACCOUNT_SUSPENDED",
    ] {
        *injected_403_code.lock().unwrap() = Some(code);

        let copy_err = save_document_as_copy_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: doc.document.document_session_id,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(copy_err.ipc_code(), code);
        assert!(matches!(copy_err, DesktopError::Server { status: 403, .. }));

        let reload_err = reload_document_session_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.editor_io,
            &proxy_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: doc.document.document_session_id,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(reload_err.ipc_code(), code);
        assert!(matches!(
            reload_err,
            DesktopError::Server { status: 403, .. }
        ));

        let overwrite_err = force_overwrite_document_session_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.editor_io,
            &proxy_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(overwrite_err.ipc_code(), code);
        assert!(matches!(
            overwrite_err,
            DesktopError::Server { status: 403, .. }
        ));
    }

    // Genuine RBAC/capability denial (`ROLE_INSUFFICIENT`) MUST still map to `capability_denied`.
    *injected_403_code.lock().unwrap() = Some("ROLE_INSUFFICIENT");
    for actual in [
        save_document_as_copy_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: doc.document.document_session_id,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        force_overwrite_document_session_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.editor_io,
            &proxy_stack.lok,
            ForceOverwriteDocumentSessionRequest {
                document_session_id: doc.document.document_session_id,
                confirm_overwrite: true,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: None,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
        reload_document_session_inner(
            &proxy_stack.state,
            &proxy_stack.editor,
            &proxy_stack.editor_io,
            &proxy_stack.lok,
            &NoopLokEventSink,
            ReloadDocumentSessionRequest {
                document_session_id: doc.document.document_session_id,
                expected_session_id: Some(proxy_sid),
                device_id: Some(alice.device_id.clone()),
            },
        )
        .await
        .unwrap_err()
        .ipc_code(),
    ] {
        assert_eq!(actual, "capability_denied");
    }
    assert!(
        !proxy_stack
            .editor
            .is_session_open(doc.document.document_session_id),
        "M-4: reload capability_denied must close open editor session"
    );
}

// ===========================================================================
// 8. Restricted Share-Only Collaborator (No Manifest Access) Reload & Force Overwrite
//    + Remote `.txt -> .md` Rename Consistency + Branch B Concurrent Rename Path Sync
// ===========================================================================
#[tokio::test]
async fn e2e_restricted_share_only_collaborator_force_overwrite_and_remote_rename_consistency() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_sh",
            "alice_sh@veil.test",
            "AliceShPw!2026",
            "dev_alice_sh_v3",
            "AliceShKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_sh",
            "bob_sh@veil.test",
            "BobShPw!2026",
            "dev_bob_sh_v3",
            "BobShKs!2026",
        )
        .await;
    // Carol has NO workspace-level membership (manifest retrieve returns 403 NO_ROLE_ASSIGNMENT).
    let carol = h
        .provision_user(
            "carol_sh",
            "carol_sh@veil.test",
            "CarolShPw!2026",
            "dev_carol_sh_v3",
            "CarolShKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Share-Only & Rename Workspace")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;
    let carol_stack = h.build_desktop_stack(&carol.config_dir);
    let carol_sid = h.login_desktop(&carol_stack.state, &carol, true).await;

    // --- 8A. Restricted share-only collaborator (`carol`, zero workspace role) ---
    let tmp_dir = tempfile::tempdir().unwrap();
    let restricted_file = tmp_dir.path().join("SharedRestricted.txt");
    fs::write(&restricted_file, b"Initial restricted shared content\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_restricted = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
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
            workspace_id: ws_id.clone(),
            resource_id: res_restricted.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "editor".to_owned(),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    let alice_restricted = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_restricted.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let carol_restricted = carol_stack
        .editor_io
        .open_editable_document(
            &carol_stack.state,
            &carol_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_restricted.clone(),
                device_id: Some(carol.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(carol_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Alice saves a newer revision first.
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_restricted.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice concurrent edit\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_restricted.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    // Carol verifies `reload_document_session_inner` works cleanly without manifest access.
    let carol_reloaded = reload_document_session_inner(
        &carol_stack.state,
        &carol_stack.editor,
        &carol_stack.editor_io,
        &carol_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: carol_restricted.document.document_session_id,
            expected_session_id: Some(carol_sid),
            device_id: Some(carol.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        carol_reloaded.editor_buffer.as_ref().unwrap().content,
        EditableDocumentContent::Txt {
            text: "Alice concurrent edit\n".to_owned(),
        }
    );

    // Carol edits locally, Alice saves again to create a conflict, and Carol force-overwrites
    // cleanly via Branch B (`in_place_if_match`) without workspace manifest access!
    let _ = carol_stack
        .editor
        .apply_edit(
            &carol_stack.state,
            EditorApplyEditRequest {
                document_session_id: carol_restricted.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Carol share-only Branch B overwrite\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = alice_stack
        .editor
        .apply_edit(
            &alice_stack.state,
            EditorApplyEditRequest {
                document_session_id: alice_restricted.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice second concurrent edit\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = alice_stack
        .editor_io
        .save_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: alice_restricted.document.document_session_id,
                passphrase: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(alice_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();

    h.refresh_step_up(&carol_stack.state, &carol).await;
    let conflict_err = carol_stack
        .editor_io
        .save_document(
            &carol_stack.state,
            &carol_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: carol_restricted.document.document_session_id,
                passphrase: None,
                device_id: Some(carol.device_id.clone()),
                expected_session_id: Some(carol_sid),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(conflict_err.ipc_code(), "storage_conflict");

    h.refresh_step_up(&carol_stack.state, &carol).await;
    let carol_ow = force_overwrite_document_session_inner(
        &carol_stack.state,
        &carol_stack.editor,
        &carol_stack.editor_io,
        &carol_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: carol_restricted.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(carol_sid),
            device_id: Some(carol.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(carol_ow.overwrite_branch, "in_place_if_match");
    assert_eq!(
        carol_ow.key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );
    assert!(carol_ow.wk_version.is_none());
    assert!(carol_ow.manifest_revision.is_none());

    let alice_reloaded_after_carol = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_restricted.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        alice_reloaded_after_carol
            .editor_buffer
            .as_ref()
            .unwrap()
            .content,
        EditableDocumentContent::Txt {
            text: "Carol share-only Branch B overwrite\n".to_owned(),
        }
    );

    // --- 8B. Remote `.txt -> .md` rename during `reload_document_session_inner` MUST reconcile
    // `editor_kind == MarkdownWiki` matching `editor_buffer.format == Markdown` ---
    let notes_file = tmp_dir.path().join("Notes.txt");
    fs::write(&notes_file, b"# Heading\nOriginal notes\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_notes = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![notes_file],
    )
    .await
    .unwrap();
    let notes_res_id = up_notes.uploaded[0].resource_id.clone();

    let alice_notes = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: notes_res_id,
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(alice_notes.buffer.format, EditableDocumentFormat::Txt);

    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = rename_workspace_item_inner(
        &bob_stack.state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Notes.txt".to_owned(),
            new_name: "Notes.md".to_owned(),
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    let reloaded_notes = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_notes.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(reloaded_notes.document.virtual_path, "/Notes.md");
    assert_eq!(reloaded_notes.document.original_filename, "Notes.md");
    assert_eq!(reloaded_notes.editor_kind, DraftEditorKind::MarkdownWiki);
    let notes_buf = reloaded_notes.editor_buffer.as_ref().unwrap();
    assert_eq!(notes_buf.format, EditableDocumentFormat::Markdown);
    assert!(matches!(
        notes_buf.content,
        EditableDocumentContent::Markdown { .. }
    ));

    // --- 8C. Branch B concurrent rename heals & syncs `editor.sync_session_path` ---
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = rename_workspace_item_inner(
        &bob_stack.state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Notes.md".to_owned(),
            new_name: "NotesRenamed.md".to_owned(),
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let branch_b_ow = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_notes.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new("# Heading\nBranch B renamed content\n")),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(branch_b_ow.overwrite_branch, "in_place_if_match");
    let synced_buf = alice_stack
        .editor
        .get_buffer_for_session(
            &alice_stack.state,
            alice_notes.document.document_session_id,
            Some(alice_sid),
        )
        .unwrap();
    assert_eq!(synced_buf.virtual_path, "/NotesRenamed.md");
    assert_eq!(synced_buf.original_filename, "NotesRenamed.md");
}

// ===========================================================================
// 9. Round-1 E2E: Branch A Overwrite (Wiki + Mock-LOK) & Wiki Landing-Page Conflict Copies
// ===========================================================================

#[tokio::test]
async fn e2e_round1_branch_a_wiki_and_mock_lok_plus_wiki_landing_page_copies() {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_r1_ba",
            "alice_r1_ba@veil.test",
            "AliceR1BaPw!2026",
            "dev_alice_r1_ba_v3",
            "AliceR1BaKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_r1_ba",
            "bob_r1_ba@veil.test",
            "BobR1BaPw!2026",
            "dev_bob_r1_ba_v3",
            "BobR1BaKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Round1 Branch A Wiki+LOK")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    // --- 9A. Branch A (`key_rotation`) overwrite on Markdown Wiki ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wiki_created = wiki_create_page_inner(
        &alice_stack.state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Arch.md".to_owned(),
            initial_content: SecretText::new("# Arch v1\n"),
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

    let alice_wiki = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_wiki = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wiki_created.resource_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Save a local draft for Alice so we verify Branch A overwrite clears `.vdraft`.
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_wiki.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("# Arch v2 Alice Branch A\n")),
            force: true,
        },
    )
    .await
    .unwrap();

    // Bob performs a key-rotating save (`key_version` 1 -> 2, new opaque blob).
    let _ = bob_stack
        .editor
        .apply_edit(
            &bob_stack.state,
            EditorApplyEditRequest {
                document_session_id: bob_wiki.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Arch v2 Bob Rotated\n".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_wiki_rot = bob_stack
        .editor_io
        .save_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorSaveDocumentRequest {
                document_session_id: bob_wiki.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_wiki_rot.key_version, 2);

    // Alice force-overwrites via Branch A (`key_version` 2 -> 3) with `markdown_content`.
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let alice_wiki_ow = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_wiki.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: Some(SecretText::new("# Arch v3 Alice Branch A Winner\n")),
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(alice_wiki_ow.overwrite_branch, "key_rotation");
    assert!(alice_wiki_ow.rotated);
    assert_eq!(alice_wiki_ow.key_version, 3);
    assert!(alice_wiki_ow.draft_deleted);
    assert!(alice_wiki_ow.manifest_revision.is_some());

    // Bob reloads and verifies Alice's rotated Markdown content.
    let bob_wiki_reloaded = reload_document_session_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: bob_wiki.document.document_session_id,
            expected_session_id: Some(bob_sid),
            device_id: Some(bob.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_wiki_reloaded.document.key_version, 3);
    assert_eq!(
        bob_wiki_reloaded.editor_buffer.as_ref().unwrap().content,
        EditableDocumentContent::Markdown {
            text: "# Arch v3 Alice Branch A Winner\n".to_owned(),
        }
    );

    // --- 9B. Branch A (`key_rotation`) overwrite on Mock-LOK Office `.docx` ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let docx_created = create_office_document_inner(
        &alice_stack.state,
        CreateOfficeDocumentRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            title: "Plan".to_owned(),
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
    let alice_lok = alice_stack
        .lok
        .open_document(
            &alice_stack.state,
            &alice_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_lok = bob_stack
        .lok
        .open_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            &NoopLokEventSink,
            LokOpenDocumentRequest {
                document_session_id: None,
                workspace_id: Some(ws_id.clone()),
                resource_id: Some(docx_created.resource_id.clone()),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    // Bob types & rotates key (`key_version` 1 -> 2).
    let _ = bob_stack
        .lok
        .post_key(
            &bob_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: bob_lok.document.document_session_id,
                expected_session_id: Some(bob_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'B'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let bob_lok_rot = bob_stack
        .lok
        .save_document(
            &bob_stack.state,
            &bob_stack.editor_io,
            EditorSaveDocumentRequest {
                document_session_id: bob_lok.document.document_session_id,
                passphrase: None,
                device_id: Some(bob.device_id.clone()),
                expected_session_id: Some(bob_sid),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(bob_lok_rot.key_version, 2);

    // Alice types & force-overwrites via Branch A (`key_version` 2 -> 3).
    let _ = alice_stack
        .lok
        .post_key(
            &alice_stack.state,
            &NoopLokEventSink,
            LokPostKeyRequest {
                document_session_id: alice_lok.document.document_session_id,
                expected_session_id: Some(alice_sid),
                event_type: LokKeyEventType::KeyInput,
                char_code: i32::from(b'A'),
                key_code: 0,
            },
        )
        .await
        .unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let alice_lok_ow = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_lok.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(alice_lok_ow.overwrite_branch, "key_rotation");
    assert!(alice_lok_ow.rotated);
    assert_eq!(alice_lok_ow.key_version, 3);
    assert_eq!(
        alice_stack
            .lok
            .is_document_dirty(alice_lok.document.document_session_id),
        Some(false)
    );

    // Bob reloads Mock-LOK and receives Alice's rotated blob (`key_version == 3`) cleanly.
    let bob_lok_reloaded = reload_document_session_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: bob_lok.document.document_session_id,
            expected_session_id: Some(bob_sid),
            device_id: Some(bob.device_id.clone()),
        },
    )
    .await
    .unwrap();
    assert_eq!(bob_lok_reloaded.document.key_version, 3);
    assert_eq!(bob_lok_reloaded.editor_kind, DraftEditorKind::RichOffice);
    assert!(!bob_lok_reloaded.dirty);

    // --- 9C. Wiki landing-page conflict copies (`/Docs/index.md` & `/Section.md`) ---
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = create_workspace_folder_inner(
        &alice_stack.state,
        CreateWorkspaceFolderRequest {
            workspace_id: ws_id.clone(),
            parent_folder_path: "/".to_owned(),
            folder_name: "Docs".to_owned(),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .await
    .unwrap();

    for (landing_path, expected_prefix, body) in [
        (
            "/Docs/index.md",
            "/Docs/index (Conflict Copy ",
            "# Docs Landing Conflict Copy\n",
        ),
        (
            "/Section.md",
            "/Section (Conflict Copy ",
            "# Section Landing Conflict Copy\n",
        ),
    ] {
        h.refresh_step_up(&alice_stack.state, &alice).await;
        let created = wiki_create_page_inner(
            &alice_stack.state,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: landing_path.to_owned(),
                initial_content: SecretText::new("# Baseline\n"),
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

        let opened = alice_stack
            .editor_io
            .open_editable_document(
                &alice_stack.state,
                &alice_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.clone(),
                    resource_id: created.resource_id.clone(),
                    device_id: Some(alice.device_id.clone()),
                    passphrase: None,
                    expected_session_id: Some(alice_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();

        h.refresh_step_up(&alice_stack.state, &alice).await;
        let copy = save_document_as_copy_inner(
            &alice_stack.state,
            &alice_stack.editor,
            &alice_stack.lok,
            SaveDocumentAsCopyRequest {
                document_session_id: opened.document.document_session_id,
                expected_session_id: Some(alice_sid),
                device_id: Some(alice.device_id.clone()),
                markdown_content: Some(SecretText::new(body)),
                cipher_suite: None,
            },
        )
        .await
        .unwrap();
        assert!(
            copy.virtual_path.starts_with(expected_prefix)
                && Path::new(&copy.virtual_path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md")),
            "unexpected landing-page copy path: {}",
            copy.virtual_path
        );

        let reopened_copy = alice_stack
            .editor_io
            .open_editable_document(
                &alice_stack.state,
                &alice_stack.editor,
                EditorIoOpenRequest {
                    workspace_id: ws_id.clone(),
                    resource_id: copy.resource_id.clone(),
                    device_id: Some(alice.device_id.clone()),
                    passphrase: None,
                    expected_session_id: Some(alice_sid),
                    close_previous_editor_sessions: true,
                    read_only: false,
                    skip_edit_lease: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            reopened_copy.buffer.content,
            EditableDocumentContent::Markdown {
                text: body.to_owned(),
            }
        );
    }
}

// ===========================================================================
// 10. Round-1 E2E: H-1 Manifest-Deleted Branch B, M-2 Office Format Transition,
//     M-3 Watermark Escalation, M-4 Reload Manifest Deletion & Revocation Teardown,
//     and M-5 Restricted Stale WKEK Fail-Closed
// ===========================================================================

#[tokio::test]
async fn e2e_round1_manifest_deletion_revocation_format_transition_watermark_escalation_and_restricted_stale_wkek()
 {
    let h = ConflictE2eHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .provision_user(
            "alice_r1_sec",
            "alice_r1_sec@veil.test",
            "AliceR1SecPw!2026",
            "dev_alice_r1_sec_v3",
            "AliceR1SecKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_r1_sec",
            "bob_r1_sec@veil.test",
            "BobR1SecPw!2026",
            "dev_bob_r1_sec_v3",
            "BobR1SecKs!2026",
        )
        .await;

    let ws_id = h
        .create_workspace(&mut admin, &alice, "Round1 Security Invariants")
        .await;
    h.grant_workspace_member(&alice, &ws_id, &bob, "editor")
        .await;

    let alice_stack = h.build_desktop_stack(&alice.config_dir);
    let bob_stack = h.build_desktop_stack(&bob.config_dir);
    let alice_sid = h.login_desktop(&alice_stack.state, &alice, true).await;
    let bob_sid = h.login_desktop(&bob_stack.state, &bob, true).await;

    let tmp_dir = tempfile::tempdir().unwrap();

    // --- 10A. H-1 & M-4: Remove entry from WorkspaceManifest ONLY while blob & server resource
    //          remain reachable at the same key_version -> Branch B overwrite MUST fail closed
    //          with Conflict preserving `.vdraft`, AND reload MUST propagate Conflict. ---
    let gone_file = tmp_dir.path().join("ManifestGone.txt");
    fs::write(&gone_file, b"Initial content\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_gone = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![gone_file],
    )
    .await
    .unwrap();
    let gone_res_id = up_gone.uploaded[0].resource_id.clone();

    let alice_gone = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: gone_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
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
                document_session_id: alice_gone.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice unsaved local edits\n".to_owned(),
                },
            },
        )
        .unwrap();
    let _ = save_document_draft_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentDraftRequest {
            document_session_id: alice_gone.document.document_session_id,
            expected_session_id: Some(alice_sid),
            editor_kind: Some(DraftEditorKind::Basic),
            markdown_content: None,
            force: true,
        },
    )
    .await
    .unwrap();

    // Mutate encrypted WorkspaceManifest directly to remove `/ManifestGone.txt` while leaving
    // its server resource + blind-storage `.vblob` untouched at the same `key_version`.
    {
        let store = SessionStore::new(bob.config_dir.clone());
        let sess = store.load_for_server(&h.server_url).unwrap();
        let dev_id = DeviceId::new(&bob.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let reg = PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new(bob.passphrase.clone()), &reg)
                .unwrap(),
        );
        let api = VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock())
            .with_dpop_signer(dev_id.clone(), kp_handle.clone());
        let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&ws_id).unwrap();
        let storage_ws_id = core_ws_id.to_storage_id().unwrap();
        let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
        let manifest_ret = ephemeral_retrieve_verified(
            &api,
            &store,
            &sess,
            None,
            &core_ws_id,
            &manifest_res,
            &dev_id,
            None,
            h.clock.now(),
        )
        .await
        .unwrap();
        let manifest_env = manifest_ret
            .envelopes
            .iter()
            .find(|e| {
                e.recipient_device_id == dev_id.as_str()
                    && e.key_version == manifest_ret.current_key_version
            })
            .unwrap();
        let (wkek_buf, manifest_cipher) = kp_handle.with_lock(|kp| {
            unwrap_workspace_key_from_server(
                manifest_env,
                kp,
                core_ws_id.as_str(),
                dev_id.as_str(),
                manifest_ret.current_key_version,
                MemoryLockPolicy::NoLock,
            )
            .unwrap()
        });
        let wkek_key = PayloadKey::from_secret_buffer(wkek_buf).unwrap();
        let manifest_addr = BlobAddress::new(
            storage_ws_id.clone(),
            BlobId::new(&manifest_ret.current_blob_id).unwrap(),
        );
        let backend =
            NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(h.sync_root.path()))
                .unwrap();
        backend.mount_workspace(&storage_ws_id).await.unwrap();
        let (raw_bytes, meta) = backend
            .get_blob(&manifest_addr)
            .await
            .unwrap()
            .into_bytes_bounded(4 * 1024 * 1024)
            .await
            .unwrap();
        let mut manifest = EncryptedWorkspaceManifest::from_bytes(&raw_bytes)
            .unwrap()
            .open(&crypto_ws_id, &wkek_key, WORKSPACE_MANIFEST_AAD_CONTEXT)
            .unwrap();
        manifest.entries.remove("/ManifestGone.txt");
        manifest.custom_attributes.remove("res:/ManifestGone.txt");
        let effective_ts = h.clock.now().max(manifest.created_at);
        manifest.bump_revision(effective_ts).unwrap();
        let sealed_wire = EncryptedWorkspaceManifest::seal(
            &crypto_ws_id,
            &manifest,
            manifest_cipher,
            &wkek_key,
            WORKSPACE_MANIFEST_AAD_CONTEXT,
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        backend
            .put_blob_atomic(
                &manifest_addr,
                BlobStream::from_bytes(sealed_wire),
                WriteCondition::IfMatch(meta.version),
            )
            .await
            .unwrap();
    }

    // H-1: Branch B force-overwrite MUST fail closed with Conflict and MUST preserve `.vdraft`.
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let branch_b_deleted_err = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_gone.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(branch_b_deleted_err, DesktopError::Conflict(_)),
        "H-1: Branch B overwrite of manifest-deleted doc must fail closed with Conflict, got {branch_b_deleted_err:?}"
    );
    let drafts_still_present = list_recoverable_drafts_inner(
        &alice_stack.state,
        &ListRecoverableDraftsRequest {
            workspace_id: Some(ws_id.clone()),
            resource_id: Some(gone_res_id.clone()),
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
        },
    )
    .unwrap();
    assert!(
        drafts_still_present
            .drafts
            .iter()
            .any(|d| d.resource_id == gone_res_id),
        "H-1: failed Branch B overwrite must preserve local .vdraft"
    );

    // M-4 (manifest deletion): reload_document_session MUST propagate Conflict instead of
    // silently reloading the unindexed blob.
    let reload_deleted_err = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_gone.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(reload_deleted_err, DesktopError::Conflict(_)),
        "M-4: reload of manifest-deleted doc must propagate Conflict, got {reload_deleted_err:?}"
    );

    // --- 10B. M-2: Basic `.txt -> .docx` remote format transition MUST fail closed pre-commit ---
    let fmt_file = tmp_dir.path().join("Convert.txt");
    fs::write(&fmt_file, b"Plain text v1\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_fmt = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![fmt_file],
    )
    .await
    .unwrap();
    let fmt_res_id = up_fmt.uploaded[0].resource_id.clone();

    let alice_fmt = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: fmt_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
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
                document_session_id: alice_fmt.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Alice dirty text preserved\n".to_owned(),
                },
            },
        )
        .unwrap();

    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = rename_workspace_item_inner(
        &bob_stack.state,
        RenameWorkspaceItemRequest {
            workspace_id: ws_id.clone(),
            item_kind: WorkspaceItemKind::File,
            current_path: "/Convert.txt".to_owned(),
            new_name: "Convert.docx".to_owned(),
            device_id: Some(bob.device_id.clone()),
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    let fmt_err = reload_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: alice_fmt.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(fmt_err, DesktopError::InvalidInput(_)),
        "M-2: .txt -> .docx transition must fail closed with InvalidInput, got {fmt_err:?}"
    );
    // Open dirty session remains intact because failure happened pre-commit!
    let intact_buf = alice_stack
        .editor
        .get_buffer_for_session(
            &alice_stack.state,
            alice_fmt.document.document_session_id,
            Some(alice_sid),
        )
        .unwrap();
    assert_eq!(
        intact_buf.content,
        EditableDocumentContent::Txt {
            text: "Alice dirty text preserved\n".to_owned(),
        }
    );

    // --- 10C. M-4 (Confirmed Access Revocation): reload_document_session MUST tear down
    //          the open editable session & editor on confirmed CapabilityDenied! ---
    let rev_file = tmp_dir.path().join("RevokedAccess.txt");
    fs::write(&rev_file, b"Shared doc\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_rev = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![rev_file],
    )
    .await
    .unwrap();
    let rev_res_id = up_rev.uploaded[0].resource_id.clone();

    let bob_rev = bob_stack
        .editor_io
        .open_editable_document(
            &bob_stack.state,
            &bob_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: rev_res_id.clone(),
                device_id: Some(bob.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(bob_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let bob_rev_doc_id = bob_rev.document.document_session_id;
    assert!(bob_stack.editor.is_session_open(bob_rev_doc_id));

    // Install ABAC Deny rule for this resource to simulate confirmed access revocation.
    let deny_rule = AbacRule {
        rule_id: Uuid::new_v4(),
        workspace_id: WorkspaceId::new(&ws_id).unwrap(),
        resource_id: Some(ResourceId::new(&rev_res_id).unwrap()),
        effect: AbacEffect::Deny,
        priority: 200,
        condition: AbacCondition::Always,
        capabilities: None,
        enabled: true,
        created_by: UserId::new(&alice.user_id).unwrap(),
        created_at: h.clock.now(),
        updated_at: h.clock.now(),
    };
    h.policy_store.create_abac_rule(deny_rule).await.unwrap();

    let rev_err = reload_document_session_inner(
        &bob_stack.state,
        &bob_stack.editor,
        &bob_stack.editor_io,
        &bob_stack.lok,
        &NoopLokEventSink,
        ReloadDocumentSessionRequest {
            document_session_id: bob_rev_doc_id,
            expected_session_id: Some(bob_sid),
            device_id: Some(bob.device_id.clone()),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(rev_err, DesktopError::CapabilityDenied(_)),
        "M-4: expected CapabilityDenied on revoked reload, got {rev_err:?}"
    );
    assert!(
        !bob_stack.editor.is_session_open(bob_rev_doc_id),
        "M-4: confirmed revocation on reload MUST close open editor session"
    );
    assert!(
        bob_stack
            .state
            .document_session_summary(bob_rev_doc_id)
            .is_err(),
        "M-4: confirmed revocation on reload MUST close ActiveDocumentSession"
    );

    // --- 10D. M-3: Watermark escalation (`false -> true`) fails force_overwrite closed ---
    let wm_file = tmp_dir.path().join("Escalate.txt");
    fs::write(&wm_file, b"Before watermark rule\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_wm = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
        vec![wm_file],
    )
    .await
    .unwrap();
    let wm_res_id = up_wm.uploaded[0].resource_id.clone();

    let alice_wm = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: wm_res_id.clone(),
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    assert!(!alice_wm.document.watermark_required);

    // Escalate workspace ABAC policy to require mandatory watermarks while tab is open.
    let _wm_rule = h
        .install_workspace_watermark_rule(&ws_id, &alice.user_id, "CONFIDENTIAL-R1")
        .await;

    h.refresh_step_up(&alice_stack.state, &alice).await;
    let wm_ow_err = force_overwrite_document_session_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.editor_io,
        &alice_stack.lok,
        ForceOverwriteDocumentSessionRequest {
            document_session_id: alice_wm.document.document_session_id,
            confirm_overwrite: true,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(wm_ow_err, DesktopError::SecurityPolicyViolation(_)),
        "M-3: watermark escalation during force_overwrite must fail closed with SecurityPolicyViolation, got {wm_ow_err:?}"
    );

    // --- 10E. M-5: Restricted document copy MUST fail closed with `409 WKEK_EPOCH_STALE`
    //          when workspace WKEK epoch is stale (because copy re-seals WorkspaceManifest) ---
    let rest_file = tmp_dir.path().join("RestrictedStale.txt");
    fs::write(&rest_file, b"Restricted secret\n").unwrap();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let up_rest = upload_workspace_files_from_paths_inner(
        &alice_stack.state,
        UploadWorkspaceFilesRequest {
            workspace_id: ws_id.clone(),
            folder_path: "/".to_owned(),
            passphrase: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(alice_sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
        vec![rest_file],
    )
    .await
    .unwrap();
    let rest_res_id = up_rest.uploaded[0].resource_id.clone();

    let alice_rest = alice_stack
        .editor_io
        .open_editable_document(
            &alice_stack.state,
            &alice_stack.editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: rest_res_id,
                device_id: Some(alice.device_id.clone()),
                passphrase: None,
                expected_session_id: Some(alice_sid),
                close_previous_editor_sessions: true,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = alice_stack
        .state
        .watermark_state()
        .build_document_watermark_spec(
            &alice_stack.state,
            veil_desktop::GetDocumentWatermarkSpecRequest {
                document_session_id: alice_rest.document.document_session_id,
                force_refresh: true,
            },
        )
        .await
        .unwrap();

    // Enroll a secondary device for Bob, rotate WKEK onto it, and revoke it to trigger
    // `WKEK_EPOCH_STALE` on the workspace.
    h.enroll_extra_device(&bob, "dev_bob_r1_sec_stale_extra", "BobExtraKs!2026")
        .await;
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let _ = rotate_workspace_wkek_inner(
        &alice_stack.state,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            require_pq: true,
            confirm_revoked_signer: None,
        },
    )
    .await
    .unwrap();
    h.refresh_step_up(&bob_stack.state, &bob).await;
    let _ = revoke_account_device_inner(
        &bob_stack.state,
        RevokeAccountDeviceRequest {
            device_id: "dev_bob_r1_sec_stale_extra".to_owned(),
            root_passphrase: None,
            expected_session_id: Some(bob_sid),
        },
    )
    .await
    .unwrap();

    let blobs_before_stale_rest = h.list_all_vblobs();
    h.refresh_step_up(&alice_stack.state, &alice).await;
    let stale_copy_err = save_document_as_copy_inner(
        &alice_stack.state,
        &alice_stack.editor,
        &alice_stack.lok,
        SaveDocumentAsCopyRequest {
            document_session_id: alice_rest.document.document_session_id,
            expected_session_id: Some(alice_sid),
            device_id: Some(alice.device_id.clone()),
            markdown_content: None,
            cipher_suite: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        stale_copy_err.ipc_code(),
        "WKEK_EPOCH_STALE",
        "M-5: restricted save_document_as_copy must fail closed with WKEK_EPOCH_STALE, got {stale_copy_err:?}"
    );
    assert_eq!(
        h.list_all_vblobs(),
        blobs_before_stale_rest,
        "M-5: stale WKEK rejection on restricted copy must not stage any orphan .vblob"
    );
}
