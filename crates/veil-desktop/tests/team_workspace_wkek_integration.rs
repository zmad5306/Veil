//! End-to-end multi-user Desktop integration tests for Milestone 5 Story #100
//! and Milestone 4 sign-off cleanups:
//! 1. Multi-user team workspace (`User B` Owner, `User A` & `User C` Editors, `User D` Viewer):
//!    - `O(1)` team-pool onboarding (`workspace add-member`),
//!    - Desktop open/edit/save of `.txt` (`EditorIoService` + `EditorRuntimeManager`),
//!    - Desktop Collectives Wiki `+ New Page` & `+ New Subpage` (default `O(1)` `workspace_wrapped`
//!      AND `restricted: true` leaf-promotion preserving restricted isolation),
//!    - `--restricted` document isolation (active `WKEK` holder cannot decrypt),
//!    - `Viewer` `ViewOnly` enforcement,
//!    - Member revocation + `WKEK v1 -> v2` rotation (`workspace rotate-wkek --remove-member`),
//!    - Immediate `403` lockout of revoked User A,
//!    - Seamless historical `WKEK v2 -> v1` chain read by remaining Editor User C,
//!    - Automatic **lazy DEK rotation on save** (`rotate_key: false` -> `rotated: true`,
//!      `key_version: 2`, `wk_version: 2`, fresh blob, zero per-device fan-out, forward secrecy!).
//! 2. M4 Sign-off Cleanups E2E:
//!    - `EditorIoService::attach_to_desktop_state` independently tears down active I/O channels on
//!      `#44` watermark fail-closed (without needing `LokBridgeManager`),
//!    - `DesktopAppState::session_state()` proactively enforces `claim_expires_at` and
//!      `access_expires_at` and fires purge/close hooks cleanly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use veil_cli::{
    CapabilityAccessMode, Cli, CliClock, ScriptedSecretInput, SecretText, run_cli_with_io_and_clock,
};
use veil_crypto::{KdfParams, OpaqueBlobName, PayloadKey, SealedBlob, WorkspaceId as CryptoWsId};
use veil_desktop::{
    CreateWikiPageRequest, CreateWikiSubpageRequest, DesktopAppState, DesktopError,
    DesktopRuntimeConfig, EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest,
    EditorIoService, EditorRuntimeManager, EditorSaveDocumentRequest, ListWorkspaceEntriesRequest,
    LoginRequest, OpenDocumentSessionRequest, ReportWatermarkFailClosedRequest,
    SessionLifecycleStatus, VerifyTotpRequest, report_watermark_fail_closed_inner,
    wiki_create_page_inner, wiki_create_subpage_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-m5-desktop-wkek-bootstrap-2026";

struct AdminActor {
    access_token: String,
    step_up_token: String,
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

struct M5DesktopHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl M5DesktopHarness {
    async fn spawn() -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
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
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 10;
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

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    fn generate_totp_code(&self, base32_secret: &str) -> String {
        let secret_bytes = Secret::Encoded(base32_secret.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            Some("Veil".to_owned()),
            "desktop@veil.test".to_owned(),
        );
        let now_u64 = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(now_u64)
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
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "m5_desk_admin@veil.test",
                "password": "AdminDeskPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": "m5_desk_admin@veil.test",
                "password": "AdminDeskPassword!2026"
            }))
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
            .json(&json!({ "current_password": "AdminDeskPassword!2026" }))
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
        let step_up: Value = self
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
        step_up["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);

        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "user_id": user_id,
                "role": role
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn provision_user(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("desk_{label}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await;
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut enroll_in,
            )
            .await;
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let _ = self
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
                },
                self.cli_clock(),
            )
            .unwrap(),
        )
    }

    async fn login_desktop(&self, state: &DesktopAppState, user: &ProvisionedUser) -> Uuid {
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
        dto.session_id.unwrap()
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

    async fn upload_doc(
        &self,
        user: &ProvisionedUser,
        workspace_id: &str,
        filename: &str,
        virtual_path: &str,
        payload: &[u8],
        restricted: bool,
    ) -> (String, String) {
        let staging = tempfile::tempdir().unwrap();
        let local_path = staging.path().join(filename);
        fs::write(&local_path, payload).unwrap();

        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let mut up_in = ScriptedSecretInput::from_stdin_lines([user.passphrase.clone(), code]);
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
        if restricted {
            args.push("--restricted");
        }
        let out = self.run_cli(&user.config_dir, &args, &mut up_in).await;
        (
            out["resource_id"].as_str().unwrap().to_owned(),
            out["opaque_blob_id"].as_str().unwrap().to_owned(),
        )
    }
}

#[tokio::test]
async fn multi_user_team_pool_desktop_open_edit_wiki_restricted_isolation_and_lazy_dek_rotation() {
    let h = M5DesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let user_b = h
        .provision_user(
            "owner_b",
            "desk_owner_b@veil.test",
            "OwnerBDesk!2026",
            "dev_desk_b",
            "OwnerBKey!2026",
        )
        .await;
    let user_a = h
        .provision_user(
            "editor_a",
            "desk_editor_a@veil.test",
            "EditorADesk!2026",
            "dev_desk_a",
            "EditorAKey!2026",
        )
        .await;
    let user_c = h
        .provision_user(
            "editor_c",
            "desk_editor_c@veil.test",
            "EditorCDesk!2026",
            "dev_desk_c",
            "EditorCKey!2026",
        )
        .await;
    let user_d = h
        .provision_user(
            "viewer_d",
            "desk_viewer_d@veil.test",
            "ViewerDDesk!2026",
            "dev_desk_d",
            "ViewerDKey!2026",
        )
        .await;

    // Owner B creates workspace & mounts.
    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Team Desk WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &user_b.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut m_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut m_in,
        )
        .await;

    // Owner B uploads team-pool `.txt` doc AND `--restricted` `/Exec/Secret.txt`.
    let (team_txt_res, initial_blob_id) = h
        .upload_doc(
            &user_b,
            &ws_id,
            "notes.txt",
            "/Team/Notes.txt",
            b"Initial team notes v1",
            false,
        )
        .await;
    let (restricted_res, _) = h
        .upload_doc(
            &user_b,
            &ws_id,
            "secret.txt",
            "/Exec/Secret.txt",
            b"Executive restricted payload",
            true,
        )
        .await;

    // Owner B onboards Editor A, Editor C, and Viewer D via O(1) `workspace add-member`.
    for (member, role) in [
        (&user_a, "editor"),
        (&user_c, "editor"),
        (&user_d, "viewer"),
    ] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            user_b.passphrase.clone(),
            h.generate_totp_code(&user_b.totp_secret),
        ]);
        let add_out = h
            .run_cli(
                &user_b.config_dir,
                &[
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &ws_id,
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
        assert_eq!(add_out["shared_envelopes"], 1);
    }

    let state_b = h.desktop_state(&user_b.config_dir);
    let state_a = h.desktop_state(&user_a.config_dir);
    let state_c = h.desktop_state(&user_c.config_dir);
    let state_d = h.desktop_state(&user_d.config_dir);

    let sid_b = h.login_desktop(&state_b, &user_b).await;
    let sid_a = h.login_desktop(&state_a, &user_a).await;
    let sid_c = h.login_desktop(&state_c, &user_c).await;
    let sid_d = h.login_desktop(&state_d, &user_d).await;

    // 1. User A (Editor) creates a Collectives Wiki page + promotes it to a folder + subpage ->
    //    both default to O(1) `workspace_wrapped` so Editor C opens them immediately!
    let wiki_leaf = wiki_create_page_inner(
        &state_a,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Wiki/Architecture.md".to_owned(),
            initial_content: SecretText::new("# Architecture\nTeam-pool wiki leaf.\n".to_owned()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
            device_id: Some(user_a.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        wiki_leaf.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert_eq!(wiki_leaf.wk_version, Some(1));

    let wiki_sub = wiki_create_subpage_inner(
        &state_a,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Wiki/Architecture.md".to_owned(),
            subpage_title: "Key Hierarchy".to_owned(),
            initial_content: SecretText::new("# Key Hierarchy\nWKEK -> DEK.\n".to_owned()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
            device_id: Some(user_a.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        wiki_sub.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert_eq!(
        wiki_sub.promoted_to.as_deref(),
        Some("/Wiki/Architecture/Readme.md")
    );

    // Editor C immediately opens User A's promoted wiki subpage without any per-file sharing!
    let c_wiki_open = state_c
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: wiki_sub.resource_id.clone(),
            device_id: Some(user_c.device_id.clone()),
            passphrase: Some(SecretText::new(user_c.passphrase.clone())),
        })
        .await
        .unwrap();
    assert_eq!(
        c_wiki_open.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert_eq!(c_wiki_open.wk_version, Some(1));
    let _ = state_c.close_document_session(c_wiki_open.document_session_id);

    // 2. Owner B creates a `restricted: true` Wiki page & promotes it -> promoted subpage
    //    preserves `restricted_device_envelopes`, so Editor A CANNOT open either page!
    let restricted_wiki = wiki_create_page_inner(
        &state_b,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Exec/BoardNotes.md".to_owned(),
            initial_content: SecretText::new("# Board Notes\nOwner only.\n".to_owned()),
            passphrase: Some(SecretText::new(user_b.passphrase.clone())),
            device_id: Some(user_b.device_id.clone()),
            expected_session_id: Some(sid_b),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        restricted_wiki.key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );

    let restricted_sub = wiki_create_subpage_inner(
        &state_b,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/Exec/BoardNotes.md".to_owned(),
            subpage_title: "Q4 Comp".to_owned(),
            initial_content: SecretText::new("# Q4 Comp\nStrictly restricted.\n".to_owned()),
            passphrase: Some(SecretText::new(user_b.passphrase.clone())),
            device_id: Some(user_b.device_id.clone()),
            expected_session_id: Some(sid_b),
            cipher_suite: None,
            restricted: false, // Must inherit parent's restricted mode automatically!
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        restricted_sub.key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );

    // Editor A cannot open `/Exec/Secret.txt` OR the promoted restricted wiki subpage!
    for res_id in [&restricted_res, &restricted_sub.resource_id] {
        let err = state_a
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(user_a.device_id.clone()),
                passphrase: Some(SecretText::new(user_a.passphrase.clone())),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, DesktopError::CapabilityDenied(_)),
            "expected CapabilityDenied for restricted doc, got {err:?}"
        );
    }

    // 3. Viewer D opens team-pool doc in ViewOnly mode and is blocked from Editable editor open.
    let d_open = state_d
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: team_txt_res.clone(),
            device_id: Some(user_d.device_id.clone()),
            passphrase: Some(SecretText::new(user_d.passphrase.clone())),
        })
        .await
        .unwrap();
    assert_eq!(d_open.access_mode, CapabilityAccessMode::ViewOnly);
    let _ = state_d.close_document_session(d_open.document_session_id);

    let editor_d = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let io_d = Arc::new(EditorIoService::new());
    let d_edit_err = io_d
        .open_editable_document(
            &state_d,
            &editor_d,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: team_txt_res.clone(),
                device_id: Some(user_d.device_id.clone()),
                passphrase: Some(SecretText::new(user_d.passphrase.clone())),
                expected_session_id: Some(sid_d),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        d_edit_err,
        DesktopError::CapabilityDenied(_) | DesktopError::Server { status: 403, .. }
    ));

    // 4. Owner B revokes Editor A and rotates WKEK (v1 -> v2)!
    h.advance_totp_window();
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let rot_out = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &user_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await;
    assert_eq!(rot_out["new_wk_version"], 2);

    // Revoked User A is IMMEDIATELY blocked (403) in Desktop from listing or opening!
    h.refresh_step_up(&state_a, &user_a).await;
    let a_list_err = state_a
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(user_a.device_id.clone()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        a_list_err,
        DesktopError::Server { status: 403, .. }
    ));

    // 5. Remaining Editor C opens pre-rotation (`wk_version = 1`) `/Team/Notes.txt` seamlessly
    //    via historical `WKEK v2 -> v1` chain, edits, and saves with `rotate_key: false` ->
    //    **LAZY DEK ROTATION** automatically triggers (`rotated == true`, `key_version = 2`,
    //    `wk_version = 2`, fresh blob, zero per-device fan-out)!
    h.refresh_step_up(&state_c, &user_c).await;
    let editor_c = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook_c = editor_c.attach_to_desktop_state(&state_c);
    let io_c = Arc::new(EditorIoService::new());
    let _io_hook_c = io_c.attach_to_desktop_state(&state_c);

    let open_c = io_c
        .open_editable_document(
            &state_c,
            &editor_c,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: team_txt_res.clone(),
                device_id: Some(user_c.device_id.clone()),
                passphrase: Some(SecretText::new(user_c.passphrase.clone())),
                expected_session_id: Some(sid_c),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(open_c.document.key_version, 1);
    assert_eq!(open_c.document.wk_version, Some(1));
    assert_eq!(
        open_c.document.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );

    let _ = editor_c
        .apply_edit(
            &state_c,
            EditorApplyEditRequest {
                document_session_id: open_c.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Updated by Editor C post-revocation — lazy rotated to WKEK v2!"
                        .to_owned(),
                },
            },
        )
        .unwrap();

    // Save with `rotate_key: false`! Lazy DEK rotation MUST trigger automatically because
    // document `wk_version (1) < current_wk_version (2)`.
    let saved_c = io_c
        .save_document(
            &state_c,
            &editor_c,
            EditorSaveDocumentRequest {
                document_session_id: open_c.document.document_session_id,
                passphrase: Some(SecretText::new(user_c.passphrase.clone())),
                device_id: Some(user_c.device_id.clone()),
                expected_session_id: Some(sid_c),
                rotate_key: false,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();

    assert!(
        saved_c.rotated,
        "saving a wk_v1 document after WKEK rotated to v2 MUST trigger automatic lazy DEK rotation"
    );
    assert_eq!(saved_c.previous_key_version, 1);
    assert_eq!(saved_c.key_version, 2);
    assert_eq!(saved_c.wk_version, Some(2));
    assert_eq!(
        saved_c.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    assert_ne!(saved_c.opaque_blob_id, initial_blob_id);
    assert_eq!(saved_c.stored_new_envelopes, 0);
    assert!(saved_c.manifest_revision.is_some());

    // Cryptographic forward secrecy sanity: raw new blob on disk fails decryption under any wrong key!
    let new_blob_path = h
        .sync_root
        .path()
        .join("Veil")
        .join(&ws_id)
        .join(&saved_c.opaque_blob_id);
    let new_blob_bytes = fs::read(&new_blob_path).unwrap();
    let wrong_key = PayloadKey::generate().unwrap();
    let sealed = SealedBlob {
        workspace_id: CryptoWsId::parse(&ws_id).unwrap(),
        blob_name: OpaqueBlobName::parse(&saved_c.opaque_blob_id).unwrap(),
        bytes: new_blob_bytes,
    };
    assert!(sealed.open(&wrong_key, team_txt_res.as_bytes()).is_err());

    // Owner B immediately opens Editor C's lazily-rotated `key_version = 2, wk_version = 2` doc!
    h.refresh_step_up(&state_b, &user_b).await;
    let b_open_v2 = state_b
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: team_txt_res.clone(),
            device_id: Some(user_b.device_id.clone()),
            passphrase: Some(SecretText::new(user_b.passphrase.clone())),
        })
        .await
        .unwrap();
    assert_eq!(b_open_v2.key_version, 2);
    assert_eq!(b_open_v2.wk_version, Some(2));
    assert_eq!(
        b_open_v2.plaintext_bytes,
        u64::try_from("Updated by Editor C post-revocation — lazy rotated to WKEK v2!".len())
            .unwrap()
    );
}

#[tokio::test]
async fn m4_signoff_cleanups_session_state_expiry_and_editor_io_watermark_fail_closed() {
    let h = M5DesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let owner = h
        .provision_user(
            "m4_owner",
            "m4_owner@veil.test",
            "M4OwnerPass!2026",
            "dev_m4_owner",
            "M4OwnerKey!2026",
        )
        .await;

    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "M4 Cleanup WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &owner.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut m_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let _ = h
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
            &mut m_in,
        )
        .await;

    let (res_id, _) = h
        .upload_doc(
            &owner,
            &ws_id,
            "sensitive.txt",
            "/Confidential/Sensitive.txt",
            b"Watermark & expiry cleanup verification payload",
            false,
        )
        .await;

    let state = h.desktop_state(&owner.config_dir);
    let sid = h.login_desktop(&state, &owner).await;
    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&state);
    // Attach ONLY `EditorIoService` (no `LokBridgeManager`!) to verify Cleanup #2 independently!
    let editor_io = Arc::new(EditorIoService::new());
    let _io_hook = editor_io.attach_to_desktop_state(&state);

    // Cleanup #2: Watermark fail-closed immediately closes & zeroizes EditorIoService channel.
    let opened1 = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(owner.device_id.clone()),
                passphrase: Some(SecretText::new(owner.passphrase.clone())),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .unwrap();
    let doc1_id = opened1.document.document_session_id;
    assert_eq!(editor_io.active_channel_count(), 1);

    report_watermark_fail_closed_inner(
        &state,
        &state.watermark_state(),
        &ReportWatermarkFailClosedRequest {
            document_session_id: doc1_id,
            reason: "tamper_test_m4_cleanup_2".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(
        editor_io.active_channel_count(),
        0,
        "EditorIoService MUST immediately close & zeroize its ActiveIoChannel on #44 watermark fail-closed"
    );
    let _ = state.close_document_session(doc1_id);

    // Cleanup #1: `session_state()` proactively enforces `claim_expires_at` and `access_expires_at`.
    h.refresh_step_up(&state, &owner).await;
    let opened2 = editor_io
        .open_editable_document(
            &state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: res_id.clone(),
                device_id: Some(owner.device_id.clone()),
                passphrase: Some(SecretText::new(owner.passphrase.clone())),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(state.open_document_session_count(), 1);
    assert_eq!(editor_io.active_channel_count(), 1);
    assert_eq!(editor.active_session_count(), 1);

    // Advance past capability claim TTL (120s) while keeping access token TTL (3600s) valid.
    h.clock.advance_secs(180);
    let after_claim_expiry = state.session_state();
    assert_eq!(
        after_claim_expiry.status,
        SessionLifecycleStatus::Authenticated
    );
    assert_eq!(after_claim_expiry.open_document_sessions.len(), 0);
    assert_eq!(state.open_document_session_count(), 0);
    assert_eq!(editor_io.active_channel_count(), 0);
    assert_eq!(editor.active_session_count(), 0);
    let _ = opened2;

    // Advance past access token TTL (3600s) -> `session_state()` transitions Authenticated -> Locked!
    h.clock.advance_secs(4000);
    let after_access_expiry = state.session_state();
    assert_eq!(after_access_expiry.status, SessionLifecycleStatus::Locked);
    assert!(after_access_expiry.session_id.is_none());
    assert_eq!(after_access_expiry.open_document_sessions.len(), 0);
}

#[tokio::test]
async fn restricted_save_preserves_device_key_wrapped_and_editor_cannot_promote_restricted_wiki_leaf()
 {
    let h = M5DesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let owner_b = h
        .provision_user(
            "owner_b_nd",
            "owner_b_nd@veil.test",
            "OwnerBNdPass!2026",
            "dev_nd_owner_b",
            "OwnerBNdKey!2026",
        )
        .await;
    let editor_c = h
        .provision_user(
            "editor_c_nd",
            "editor_c_nd@veil.test",
            "EditorCNdPass!2026",
            "dev_nd_editor_c",
            "EditorCNdKey!2026",
        )
        .await;
    let editor_a = h
        .provision_user(
            "editor_a_nd",
            "editor_a_nd@veil.test",
            "EditorANdPass!2026",
            "dev_nd_editor_a",
            "EditorANdKey!2026",
        )
        .await;

    // Owner B creates & mounts workspace.
    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner_b.totp_secret),
        owner_b.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &owner_b.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Restricted Non-Downgrade WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &owner_b.user_id, "owner")
        .await;

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner_b.totp_secret),
        owner_b.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &owner_b.config_dir,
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

    // Onboard Editor C and Editor A as workspace editors (both hold WKEK).
    for member in [&editor_c, &editor_a] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            owner_b.passphrase.clone(),
            h.generate_totp_code(&owner_b.totp_secret),
        ]);
        let _ = h
            .run_cli(
                &owner_b.config_dir,
                &[
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &ws_id,
                    "--user-id",
                    &member.user_id,
                    "--role",
                    "editor",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_in,
            )
            .await;
    }

    // Owner B uploads a `--restricted` document and shares it ONLY with Editor C (NOT Editor A).
    let (restr_res_id, _) = h
        .upload_doc(
            &owner_b,
            &ws_id,
            "exec_secret.txt",
            "/Exec/Secret.txt",
            b"Restricted secret v1",
            true,
        )
        .await;

    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        owner_b.passphrase.clone(),
        h.generate_totp_code(&owner_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &owner_b.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restr_res_id,
                "--recipient-user",
                &editor_c.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // Rotate workspace WKEK v1 -> v2 so `current_wk_version` advances past the doc's creation.
    h.advance_totp_window();
    let mut rot_ws_in = ScriptedSecretInput::from_stdin_lines([
        owner_b.passphrase.clone(),
        h.generate_totp_code(&owner_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &owner_b.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_ws_in,
        )
        .await;

    // Owner B opens, edits, and saves the `--restricted` doc on Desktop (both standard save AND rotate_key: true).
    let state_b = h.desktop_state(&owner_b.config_dir);
    let sid_b = h.login_desktop(&state_b, &owner_b).await;
    let editor_b = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook_b = editor_b.attach_to_desktop_state(&state_b);
    let io_b = Arc::new(EditorIoService::new());
    let _io_hook_b = io_b.attach_to_desktop_state(&state_b);

    let opened_b = io_b
        .open_editable_document(
            &state_b,
            &editor_b,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: restr_res_id.clone(),
                device_id: Some(owner_b.device_id.clone()),
                passphrase: Some(SecretText::new(owner_b.passphrase.clone())),
                expected_session_id: Some(sid_b),
                close_previous_editor_sessions: false,
            },
        )
        .await
        .unwrap();
    assert!(
        opened_b.document.wk_version.is_none(),
        "restricted doc must open in DeviceKeyWrapped mode (wk_version = None)"
    );

    let doc_b_id = opened_b.document.document_session_id;
    let _ = editor_b
        .apply_edit(
            &state_b,
            EditorApplyEditRequest {
                document_session_id: doc_b_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Restricted secret v2 (saved post-WKEK-rotation)".to_owned(),
                },
            },
        )
        .unwrap();

    // Standard save (`rotate_key: false`): MUST NOT downgrade or lazily switch to `workspace_wrapped_dek`!
    h.refresh_step_up(&state_b, &owner_b).await;
    let saved_std = io_b
        .save_document(
            &state_b,
            &editor_b,
            EditorSaveDocumentRequest {
                document_session_id: doc_b_id,
                passphrase: Some(SecretText::new(owner_b.passphrase.clone())),
                device_id: Some(owner_b.device_id.clone()),
                expected_session_id: Some(sid_b),
                rotate_key: false,
                additional_recipient_users: vec![],
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(!saved_std.rotated);
    assert_eq!(saved_std.key_version, 1);

    // Explicit key-rotation save (`rotate_key: true`): MUST preserve `DeviceKeyWrapped` (never `workspace_wrapped_dek`)!
    let _ = editor_b
        .apply_edit(
            &state_b,
            EditorApplyEditRequest {
                document_session_id: doc_b_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "Restricted secret v3 (rotated in DeviceKeyWrapped mode)".to_owned(),
                },
            },
        )
        .unwrap();
    h.refresh_step_up(&state_b, &owner_b).await;
    let saved_rot = io_b
        .save_document(
            &state_b,
            &editor_b,
            EditorSaveDocumentRequest {
                document_session_id: doc_b_id,
                passphrase: Some(SecretText::new(owner_b.passphrase.clone())),
                device_id: Some(owner_b.device_id.clone()),
                expected_session_id: Some(sid_b),
                rotate_key: true,
                additional_recipient_users: vec![],
                cipher_suite: None,
                close_after_save: false,
            },
        )
        .await
        .unwrap();
    assert!(saved_rot.rotated);
    assert_eq!(saved_rot.key_version, 2);

    // Verify Editor C (authorized restricted collaborator) opens v2 in DeviceKeyWrapped mode (`wk_version == None`)!
    let state_c = h.desktop_state(&editor_c.config_dir);
    let sid_c = h.login_desktop(&state_c, &editor_c).await;
    let c_open = state_c
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: restr_res_id.clone(),
            device_id: Some(editor_c.device_id.clone()),
            passphrase: Some(SecretText::new(editor_c.passphrase.clone())),
        })
        .await
        .unwrap();
    assert_eq!(c_open.key_version, 2);
    assert!(
        c_open.wk_version.is_none(),
        "rotated restricted doc MUST stay DeviceKeyWrapped (wk_version = None)"
    );
    assert_eq!(
        c_open.key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );
    let _ = state_c.close_document_session(c_open.document_session_id);

    // Verify Editor A (holds WKEK v2!) STILL CANNOT open the rotated restricted document!
    let state_a = h.desktop_state(&editor_a.config_dir);
    let _sid_a = h.login_desktop(&state_a, &editor_a).await;
    let a_err = state_a
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: restr_res_id.clone(),
            device_id: Some(editor_a.device_id.clone()),
            passphrase: Some(SecretText::new(editor_a.passphrase.clone())),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(a_err, DesktopError::CapabilityDenied(_)),
        "WKEK-holding Editor A must NOT decrypt rotated restricted doc, got: {a_err:?}"
    );

    // [Item 8] Restricted Wiki leaf promotion guard:
    // Owner B creates a `--restricted` Wiki leaf page shared with Editor C.
    // Non-Admin Editor C attempting `+ New Subpage` promoting that restricted leaf MUST fail closed
    // with `DesktopError::CapabilityDenied` instead of locking out Owner B!
    h.refresh_step_up(&state_b, &owner_b).await;
    let restr_wiki = wiki_create_page_inner(
        &state_b,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/ExecWiki/BoardPlan.md".to_owned(),
            initial_content: SecretText::new("# Restricted Board Plan\n".to_owned()),
            passphrase: Some(SecretText::new(owner_b.passphrase.clone())),
            device_id: Some(owner_b.device_id.clone()),
            expected_session_id: Some(sid_b),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: vec![editor_c.user_id.clone()],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        restr_wiki.key_wrapping_mode.as_deref(),
        Some("restricted_device_envelopes")
    );

    h.refresh_step_up(&state_c, &editor_c).await;
    let promote_err = wiki_create_subpage_inner(
        &state_c,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: restr_wiki.virtual_path.clone(),
            subpage_title: "SubNote".to_owned(),
            initial_content: SecretText::new("# SubNote\n".to_owned()),
            passphrase: Some(SecretText::new(editor_c.passphrase.clone())),
            device_id: Some(editor_c.device_id.clone()),
            expected_session_id: Some(sid_c),
            cipher_suite: None,
            restricted: false,
            additional_recipient_users: vec![],
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(promote_err, DesktopError::CapabilityDenied(ref msg) if msg.contains("server-authoritative recipient metadata")),
        "non-Admin Editor promoting restricted Wiki leaf MUST fail closed, got: {promote_err:?}"
    );
}
