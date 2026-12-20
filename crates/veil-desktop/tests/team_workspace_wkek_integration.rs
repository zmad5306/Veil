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
                    require_blob_commitments: false,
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
            read_only: false,
            skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
            read_only: false,
            skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
            read_only: false,
            skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
                read_only: false,
                skip_edit_lease: false,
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
            read_only: false,
            skip_edit_lease: false,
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
            read_only: false,
            skip_edit_lease: false,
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

#[tokio::test]
async fn desktop_rotate_wkek_and_list_devices_paginate_over_100_devices_and_reject_malicious_pagination()
 {
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Body;
    use axum::extract::Request as AxumRequest;
    use axum::response::{IntoResponse as _, Response as AxumResponse};
    use axum::routing::any;
    use veil_cli::MAX_DEVICE_KEY_PAGES;
    use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
    use veil_crypto::{Ed25519SigningKey, HybridClientKeyPair, MemoryLockPolicy};
    use veil_desktop::{
        ListAccountDevicesRequest, RotateWorkspaceWkekRequest, UnlockVaultRequest,
        list_account_devices_inner, rotate_workspace_wkek_inner,
    };
    use veil_server::{
        DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
        HardwareIsolationPosture, KeyVaultStore as _,
    };

    #[derive(Clone, Copy)]
    enum PaginationFault {
        TruncatedWithoutNext,
        CyclicOffset,
        ExceedPageCap,
    }

    // Spawn linked 3-store InMemory veil-server with max_devices_per_user = 150.
    let clock = Arc::new(TestClock::new(Utc::now()));
    let identity_store = Arc::new(InMemoryIdentityStore::new());
    let policy_store = Arc::new(InMemoryPolicyStore::new());
    let key_vault = Arc::new(InMemoryKeyVaultStore::with_max_devices_per_user(150));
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
    config.totp_max_attempts = 40;
    config.totp_rate_limit_window_secs = 180;
    config.max_devices_per_user = 150;
    config.require_pq_hybrid_kem = true;
    config.require_device_pop = true;
    assert!(config.enforce_stale_wkek_on_revocation);

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();
    let router = build_router(app_state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let h = M5DesktopHarness {
        server_url: format!("http://{addr}"),
        clock,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    // Provision Owner Alice and Editor Bob (1 device each via CLI).
    let alice = h
        .provision_user(
            "page_alice",
            "page_alice@veil.test",
            "AlicePagePass!2026",
            "dev_alice_000",
            "AlicePageVault!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "page_bob",
            "page_bob@veil.test",
            "BobPagePass!2026",
            "dev_bob_000",
            "BobPageVault!2026",
        )
        .await;

    // Create workspace as Alice, grant owner role via CLI/admin, mount, and add Bob.
    let admin_totp = {
        let resp = h
            .http
            .post(h.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "page_admin@veil.test",
                "password": "AdminPagePassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let admin_cfg = h.work_dir.path().join("cfg_page_admin");
        fs::create_dir_all(&admin_cfg).unwrap();
        let mut l_in = ScriptedSecretInput::from_stdin_lines(["AdminPagePassword!2026"]);
        let _ = h
            .run_cli(
                &admin_cfg,
                &[
                    "login",
                    "--email",
                    "page_admin@veil.test",
                    "--password-stdin",
                ],
                &mut l_in,
            )
            .await;
        let mut t_in = ScriptedSecretInput::from_stdin_lines(["AdminPagePassword!2026"]);
        let totp = h
            .run_cli(
                &admin_cfg,
                &["totp", "enroll", "--password-stdin"],
                &mut t_in,
            )
            .await["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();
        let code = h.generate_totp_code(&totp);
        let mut c_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = h
            .run_cli(&admin_cfg, &["totp", "confirm", "--code-stdin"], &mut c_in)
            .await;
        h.advance_totp_window();
        let mut d_in = ScriptedSecretInput::from_stdin_lines([
            "AdminPageVault!2026".to_owned(),
            h.generate_totp_code(&totp),
        ]);
        let _ = h
            .run_cli(
                &admin_cfg,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    "dev_page_admin_01",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut d_in,
            )
            .await;
        totp
    };

    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Paginated Team Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Grant owner role to Alice via admin DPoP client.
    {
        let admin_cfg = h.work_dir.path().join("cfg_page_admin");
        let store = veil_cli::SessionStore::new(admin_cfg);
        let mut sess = store.load_for_server(&h.server_url).unwrap();
        let admin_dev = DeviceId::new("dev_page_admin_01").unwrap();
        let ks = veil_cli::EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev))
            .unwrap();
        let reg = veil_crypto::PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new("AdminPageVault!2026"), &reg)
                .unwrap(),
        );
        let api = veil_cli::VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);
        h.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(h.generate_totp_code(&admin_totp)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            &UserId::new(&alice.user_id).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        sess.purge();
    }

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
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

    h.advance_totp_window();
    let mut add_bob_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--role",
                "editor",
                "--device-id",
                &alice.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_bob_in,
        )
        .await;

    // Seed 104 extra active PQ-hybrid devices for BOTH Alice and Bob (105 each -> 2 pages each!).
    let now = h.clock.now();
    for (uid_str, prefix) in [(&alice.user_id, "dev_alice"), (&bob.user_id, "dev_bob")] {
        let uid = UserId::new(uid_str).unwrap();
        for idx in 1..=104_usize {
            let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
            let dpop = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
            let rec = DevicePublicKeyRecord {
                device_id: DeviceId::new(format!("{prefix}_{idx:03}")).unwrap(),
                user_id: uid.clone(),
                public_key_x25519: *kp.public_key().x25519.as_bytes(),
                public_key_mlkem768: Some(kp.public_key().ml_kem_768.as_bytes().to_vec()),
                public_key_ed25519: Some(*dpop.verifying_key().unwrap().as_bytes()),
                algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                trust_posture: DeviceTrustPosture::Untrusted,
                hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                label: None,
                status: DeviceKeyStatus::Active,
                enrolled_at: now,
                revoked_at: None,
            };
            key_vault.register_device_key(rec).await.unwrap();
        }
    }

    let state_alice = h.desktop_state(&alice.config_dir);
    let sid_alice = h.login_desktop(&state_alice, &alice).await;
    let _ = state_alice
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    // 1. Real 2-page `list_account_devices` (105 devices returned; zero silent truncation at 100).
    let all_alice_devices = list_account_devices_inner(
        &state_alice,
        ListAccountDevicesRequest {
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(all_alice_devices.devices.len(), 105);
    assert_eq!(
        all_alice_devices.current_device_id.as_deref(),
        Some(alice.device_id.as_str())
    );
    assert_eq!(
        all_alice_devices
            .devices
            .iter()
            .filter(|d| d.is_current_device)
            .count(),
        1
    );
    assert!(
        all_alice_devices
            .devices
            .iter()
            .any(|d| d.device_id == "dev_alice_104")
    );

    // 2. Real 2-page `rotate_workspace_wkek` across 105 Alice devices + 105 Bob devices = 210!
    h.refresh_step_up(&state_alice, &alice).await;
    let rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: Some(alice.device_id.clone()),
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(rot.previous_wk_version, 1);
    assert_eq!(rot.new_wk_version, 2);
    assert_eq!(rot.wrapped_device_count, 210);
    assert_eq!(rot.recipient_user_count, 2);
    assert!(rot.all_pq_hybrid);
    assert!(!rot.wkek_stale);

    // Verify page-2 device `dev_bob_104` actually received a v2 manifest envelope in key_vault!
    let page2_envs = key_vault
        .list_active_envelopes_for_device_version(
            &WorkspaceId::new(&ws_id).unwrap(),
            &ResourceId::new(veil_cli::WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
            &UserId::new(&bob.user_id).unwrap(),
            &DeviceId::new("dev_bob_104").unwrap(),
            2,
        )
        .await
        .unwrap();
    assert!(
        !page2_envs.is_empty(),
        "page-2 member device dev_bob_104 must have a v2 manifest envelope"
    );

    // 3. Adversarial malicious pagination proxy:
    //    - `truncated: true, next_offset: null`
    //    - cyclic `next_offset: 0`
    //    - exceeding MAX_DEVICE_KEY_PAGES (17 pages)
    let active_fault = Arc::new(Mutex::new(PaginationFault::TruncatedWithoutNext));
    let upstream_url = h.server_url.clone();
    let proxy_http = Client::new();
    let fault_for_proxy = Arc::clone(&active_fault);

    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let fault = *fault_for_proxy.lock().unwrap();
        let upstream = upstream_url.clone();
        let client = proxy_http.clone();
        async move {
            let path = req.uri().path().to_owned();
            let query = req.uri().query().map(str::to_owned);
            if path == "/v1/devices" {
                let offset_val: u64 = query
                    .as_deref()
                    .and_then(|q| {
                        q.split('&')
                            .find_map(|p| p.strip_prefix("offset="))
                            .and_then(|v| v.parse().ok())
                    })
                    .unwrap_or(0);
                let body = match fault {
                    PaginationFault::TruncatedWithoutNext => json!({
                        "devices": [],
                        "truncated": true,
                        "next_offset": null
                    }),
                    PaginationFault::CyclicOffset => json!({
                        "devices": [],
                        "truncated": true,
                        "next_offset": 0
                    }),
                    PaginationFault::ExceedPageCap => json!({
                        "devices": [],
                        "truncated": true,
                        "next_offset": offset_val + 10
                    }),
                };
                return (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response();
            }

            // Forward everything else verbatim to upstream veil-server.
            let target_uri = match query {
                Some(q) => format!("{upstream}{path}?{q}"),
                None => format!("{upstream}{path}"),
            };
            let method = req.method().clone();
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let mut fwd = client.request(method, target_uri).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    fwd = fwd.header(k, v);
                }
            }
            let resp = fwd.send().await.unwrap();
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let resp_bytes = resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder.body(Body::from(resp_bytes)).unwrap()
        }
    }));

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let proxy_state = Arc::new(
        DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: format!("http://{proxy_addr}"),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: alice.config_dir.clone(),
                sync_root: Some(h.sync_root.path().to_path_buf()),
                storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                    sync_root: None,
                },
                sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            h.cli_clock(),
        )
        .unwrap(),
    );
    let sid_proxy = h.login_desktop(&proxy_state, &alice).await;
    let _ = proxy_state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    for (fault, expected_fragment) in [
        (PaginationFault::TruncatedWithoutNext, "truncated"),
        (PaginationFault::CyclicOffset, "non-advancing"),
        (PaginationFault::ExceedPageCap, "pagination limit"),
    ] {
        *active_fault.lock().unwrap() = fault;
        let list_err = list_account_devices_inner(
            &proxy_state,
            ListAccountDevicesRequest {
                expected_session_id: Some(sid_proxy),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(list_err, DesktopError::SecurityPolicyViolation(ref m) if m.contains(expected_fragment)),
            "list_account_devices must fail closed on `{expected_fragment}`, got: {list_err:?}"
        );

        h.refresh_step_up(&proxy_state, &alice).await;
        let rot_err = rotate_workspace_wkek_inner(
            &proxy_state,
            RotateWorkspaceWkekRequest {
                workspace_id: ws_id.clone(),
                require_pq: false,
                confirm_revoked_signer: None,
                device_id: Some(alice.device_id.clone()),
                expected_session_id: Some(sid_proxy),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(rot_err, DesktopError::SecurityPolicyViolation(ref m) if m.contains(expected_fragment)),
            "rotate_workspace_wkek must fail closed on `{expected_fragment}` (limit {MAX_DEVICE_KEY_PAGES}), got: {rot_err:?}"
        );
    }
}

#[tokio::test]
async fn desktop_rotate_wkek_handles_409_strict_pq_roster_incomplete_and_5xx_staged_blob_policy() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::extract::Request as AxumRequest;
    use axum::response::{IntoResponse as _, Response as AxumResponse};
    use axum::routing::any;
    use veil_core::{DeviceId, UserId, WorkspaceId};
    use veil_crypto::{ClientKeyPair, Ed25519SigningKey, HybridClientKeyPair, MemoryLockPolicy};
    use veil_desktop::{
        RotateWorkspaceWkekRequest, UnlockVaultRequest, rotate_workspace_wkek_inner,
    };
    use veil_server::{
        DeviceKeyStatus, DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture,
        HardwareIsolationPosture, KeyVaultStore as _,
    };
    use veil_storage::{
        BlobAddress, BlobMetadata, BlobObject, BlobStream, BoxFuture, NextcloudSyncBackend,
        NextcloudSyncConfig, StorageBackend, StorageError, SyncEventStream, VersionToken,
        WorkspaceId as StorageWsId, WriteCondition,
    };

    #[derive(Clone)]
    enum RotateProxyAction {
        PassThrough,
        InjectClassicalDevice { user_id: String, device_id: String },
        InjectPqDevice { user_id: String, device_id: String },
        Return503,
    }

    struct CountingSpyBackend {
        inner: NextcloudSyncBackend,
        puts: AtomicUsize,
        deletes: AtomicUsize,
        deleted_ids: Mutex<Vec<String>>,
    }

    impl CountingSpyBackend {
        fn new(sync_root: &Path) -> Self {
            Self {
                inner: NextcloudSyncBackend::new(NextcloudSyncConfig::new(
                    sync_root.join(veil_storage::NEXTCLOUD_VEIL_ROOT_DIR),
                ))
                .unwrap(),
                puts: AtomicUsize::new(0),
                deletes: AtomicUsize::new(0),
                deleted_ids: Mutex::new(Vec::new()),
            }
        }
        fn reset(&self) {
            self.puts.store(0, Ordering::SeqCst);
            self.deletes.store(0, Ordering::SeqCst);
            self.deleted_ids.lock().unwrap().clear();
        }
        fn put_count(&self) -> usize {
            self.puts.load(Ordering::SeqCst)
        }
        fn delete_count(&self) -> usize {
            self.deletes.load(Ordering::SeqCst)
        }
        fn deleted_ids(&self) -> Vec<String> {
            self.deleted_ids.lock().unwrap().clone()
        }
    }

    impl StorageBackend for CountingSpyBackend {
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
            self.inner.get_blob(address)
        }
        fn put_blob_atomic<'a>(
            &'a self,
            address: &'a BlobAddress,
            stream: BlobStream,
            condition: WriteCondition,
        ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.inner.put_blob_atomic(address, stream, condition)
        }
        fn delete_blob<'a>(
            &'a self,
            address: &'a BlobAddress,
            expected_version: Option<&'a VersionToken>,
        ) -> BoxFuture<'a, Result<(), StorageError>> {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            self.deleted_ids
                .lock()
                .unwrap()
                .push(address.blob_id.as_str().to_owned());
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

    // Spawn linked veil-server with `require_pq_hybrid_kem = false`, `require_device_pop = true`,
    // `enforce_stale_wkek_on_revocation = true`.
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
    config.access_token_ttl_secs = 3600;
    config.refresh_token_ttl_secs = 7200;
    config.step_up_ttl_secs = 300;
    config.capability_claim_ttl_secs = 120;
    config.totp_max_attempts = 40;
    config.totp_rate_limit_window_secs = 180;
    config.require_pq_hybrid_kem = false;
    config.require_device_pop = true;
    assert!(config.enforce_stale_wkek_on_revocation);

    let app_state = AppState::with_stores(
        Arc::new(config),
        identity_store,
        policy_store,
        Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();
    let router = build_router(app_state);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let proxy_action = Arc::new(Mutex::new(RotateProxyAction::PassThrough));
    let captured_rotate_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_kv = Arc::clone(&key_vault);
    let proxy_clock = Arc::clone(&clock);
    let proxy_action_mw = Arc::clone(&proxy_action);
    let captured_mw = Arc::clone(&captured_rotate_bodies);
    let upstream_url = format!("http://{upstream_addr}");
    let proxy_http = Client::new();

    let proxy_router = Router::new().fallback(any(move |req: AxumRequest| {
        let upstream = upstream_url.clone();
        let client = proxy_http.clone();
        let kv = Arc::clone(&proxy_kv);
        let clk = Arc::clone(&proxy_clock);
        let action_lock = Arc::clone(&proxy_action_mw);
        let captured = Arc::clone(&captured_mw);
        async move {
            let path = req.uri().path().to_owned();
            let query = req.uri().query().map(str::to_owned);
            let method = req.method().clone();
            let headers = req.headers().clone();
            let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();

            if method == axum::http::Method::POST && path == "/v1/keys/rotate" {
                if let Ok(val) = serde_json::from_slice::<Value>(&body_bytes) {
                    captured.lock().unwrap().push(val);
                }
                let action = {
                    let mut guard = action_lock.lock().unwrap();
                    std::mem::replace(&mut *guard, RotateProxyAction::PassThrough)
                };
                match action {
                    RotateProxyAction::PassThrough => {}
                    RotateProxyAction::InjectClassicalDevice { user_id, device_id } => {
                        let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
                        let rec = DevicePublicKeyRecord {
                            device_id: DeviceId::new(&device_id).unwrap(),
                            user_id: UserId::new(&user_id).unwrap(),
                            public_key_x25519: *kp.public_key().as_bytes(),
                            public_key_mlkem768: None,
                            public_key_ed25519: None,
                            algorithm: DevicePublicKeyAlgorithm::X25519,
                            trust_posture: DeviceTrustPosture::Untrusted,
                            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                            label: Some("Injected Legacy".to_owned()),
                            status: DeviceKeyStatus::Active,
                            enrolled_at: clk.now(),
                            revoked_at: None,
                        };
                        kv.register_device_key(rec).await.unwrap();
                    }
                    RotateProxyAction::InjectPqDevice { user_id, device_id } => {
                        let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
                        let dpop = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
                        let rec = DevicePublicKeyRecord {
                            device_id: DeviceId::new(&device_id).unwrap(),
                            user_id: UserId::new(&user_id).unwrap(),
                            public_key_x25519: *kp.public_key().x25519.as_bytes(),
                            public_key_mlkem768: Some(
                                kp.public_key().ml_kem_768.as_bytes().to_vec(),
                            ),
                            public_key_ed25519: Some(*dpop.verifying_key().unwrap().as_bytes()),
                            algorithm: DevicePublicKeyAlgorithm::X25519MlKem768,
                            trust_posture: DeviceTrustPosture::Untrusted,
                            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                            label: Some("Injected PQ".to_owned()),
                            status: DeviceKeyStatus::Active,
                            enrolled_at: clk.now(),
                            revoked_at: None,
                        };
                        kv.register_device_key(rec).await.unwrap();
                    }
                    RotateProxyAction::Return503 => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            json!({
                                "error": {
                                    "code": "SERVICE_UNAVAILABLE",
                                    "message": "simulated transient 503 during rotate commit"
                                }
                            })
                            .to_string(),
                        )
                            .into_response();
                    }
                }
            }

            let target_uri = match query {
                Some(q) => format!("{upstream}{path}?{q}"),
                None => format!("{upstream}{path}"),
            };
            let mut fwd = client.request(method, target_uri).body(body_bytes);
            for (k, v) in &headers {
                if k != axum::http::header::HOST {
                    fwd = fwd.header(k, v);
                }
            }
            let resp = fwd.send().await.unwrap();
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let resp_bytes = resp.bytes().await.unwrap();
            let mut builder = AxumResponse::builder().status(status);
            for (k, v) in &resp_headers {
                builder = builder.header(k, v);
            }
            builder.body(Body::from(resp_bytes)).unwrap()
        }
    }));

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let _proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let h = M5DesktopHarness {
        server_url: format!("http://{proxy_addr}"),
        clock,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    // Bootstrap admin with DPoP device and provision Alice (Owner) & Bob (Editor).
    let admin_totp = {
        let resp = h
            .http
            .post(h.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "rb_admin@veil.test",
                "password": "AdminRbPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let admin_cfg = h.work_dir.path().join("cfg_rb_admin");
        fs::create_dir_all(&admin_cfg).unwrap();
        let mut l_in = ScriptedSecretInput::from_stdin_lines(["AdminRbPassword!2026"]);
        let _ = h
            .run_cli(
                &admin_cfg,
                &["login", "--email", "rb_admin@veil.test", "--password-stdin"],
                &mut l_in,
            )
            .await;
        let mut t_in = ScriptedSecretInput::from_stdin_lines(["AdminRbPassword!2026"]);
        let totp = h
            .run_cli(
                &admin_cfg,
                &["totp", "enroll", "--password-stdin"],
                &mut t_in,
            )
            .await["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();
        let code = h.generate_totp_code(&totp);
        let mut c_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = h
            .run_cli(&admin_cfg, &["totp", "confirm", "--code-stdin"], &mut c_in)
            .await;
        h.advance_totp_window();
        let mut d_in = ScriptedSecretInput::from_stdin_lines([
            "AdminRbVault!2026".to_owned(),
            h.generate_totp_code(&totp),
        ]);
        let _ = h
            .run_cli(
                &admin_cfg,
                &[
                    "device",
                    "enroll",
                    "--device-id",
                    "dev_rb_admin_01",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut d_in,
            )
            .await;
        totp
    };

    let alice = h
        .provision_user(
            "rb_alice",
            "rb_alice@veil.test",
            "AliceRbPass!2026",
            "dev_rb_alice_01",
            "AliceRbVault!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "rb_bob",
            "rb_bob@veil.test",
            "BobRbPass!2026",
            "dev_rb_bob_01",
            "BobRbVault!2026",
        )
        .await;

    // Create workspace, assign owner, mount, add Bob, upload a v1 doc.
    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Rollback Test Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();

    {
        let admin_cfg = h.work_dir.path().join("cfg_rb_admin");
        let store = veil_cli::SessionStore::new(admin_cfg);
        let mut sess = store.load_for_server(&h.server_url).unwrap();
        let admin_dev = DeviceId::new("dev_rb_admin_01").unwrap();
        let ks = veil_cli::EncryptedDeviceKeystore::load(&store.device_keystore_path(&admin_dev))
            .unwrap();
        let reg = veil_crypto::PurgeRegistry::new();
        let kp_handle = reg.register_secret(
            ks.unlock(&SecretText::new("AdminRbVault!2026"), &reg)
                .unwrap(),
        );
        let api = veil_cli::VeilApiClient::new(&h.server_url)
            .unwrap()
            .with_clock(h.cli_clock())
            .with_dpop_signer(admin_dev, kp_handle);
        h.advance_totp_window();
        let step = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(h.generate_totp_code(&admin_totp)),
            )
            .await
            .unwrap();
        sess.step_up_token = Some(step.step_up_token);
        api.assign_workspace_role(
            &sess.access_token,
            sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            &UserId::new(&alice.user_id).unwrap(),
            "owner",
        )
        .await
        .unwrap();
        sess.purge();
    }

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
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

    h.advance_totp_window();
    let mut add_bob_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &bob.user_id,
                "--role",
                "editor",
                "--device-id",
                &alice.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_bob_in,
        )
        .await;

    let (v1_doc_res_id, _) = h
        .upload_doc(
            &alice,
            &ws_id,
            "Spec.txt",
            "/Spec.txt",
            b"Historical v1 team doc",
            false,
        )
        .await;

    let spy = Arc::new(CountingSpyBackend::new(h.sync_root.path()));
    let state_alice = Arc::new(
        DesktopAppState::with_clock(
            DesktopRuntimeConfig {
                server_url: h.server_url.clone(),
                nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                config_dir: alice.config_dir.clone(),
                sync_root: Some(h.sync_root.path().to_path_buf()),
                storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                    sync_root: None,
                },
                sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                keystore_memory_lock_policy: MemoryLockPolicy::Required,
                pinned_capability_key_fingerprint: None,
                kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                require_blob_commitments: false,
            },
            h.cli_clock(),
        )
        .unwrap()
        .with_storage_backend(Arc::clone(&spy) as Arc<dyn StorageBackend>),
    );
    let sid_alice = h.login_desktop(&state_alice, &alice).await;
    let _ = state_alice
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();

    let initial_listing = state_alice
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    let orig_manifest_blob_id = initial_listing.manifest_blob_id.clone();

    // Case A: Pre-existing classical device on Bob -> client preflight MUST fail closed BEFORE
    // staging any manifest blob (`spy.put_count() == 0`) with exact 409 code!
    let pre_classical_id = DeviceId::new("dev_rb_bob_legacy_pre").unwrap();
    let pre_kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
    key_vault
        .register_device_key(DevicePublicKeyRecord {
            device_id: pre_classical_id.clone(),
            user_id: UserId::new(&bob.user_id).unwrap(),
            public_key_x25519: *pre_kp.public_key().as_bytes(),
            public_key_mlkem768: None,
            public_key_ed25519: None,
            algorithm: DevicePublicKeyAlgorithm::X25519,
            trust_posture: DeviceTrustPosture::Untrusted,
            hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
            label: Some("Bob Legacy Pre".to_owned()),
            status: DeviceKeyStatus::Active,
            enrolled_at: h.clock.now(),
            revoked_at: None,
        })
        .await
        .unwrap();

    spy.reset();
    h.refresh_step_up(&state_alice, &alice).await;
    let preflight_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            preflight_err,
            DesktopError::Server {
                status: 409,
                ref code,
                ..
            } if code == "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
        ),
        "strict-PQ preflight must emit 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION, got: {preflight_err:?}"
    );
    assert_eq!(
        preflight_err.to_ipc_dto().code,
        "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
    );
    assert_eq!(
        spy.put_count(),
        0,
        "preflight must NOT stage any manifest blob"
    );

    // Revoke Bob's pre-existing classical device (this also leaves workspace clean/stale).
    key_vault
        .revoke_device_key(&pre_classical_id, h.clock.now())
        .await
        .unwrap();

    // Case B: Concurrent classical device injected mid-rotate with `require_pq: true` ->
    // wire body has `"require_pq": true`, server returns 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION,
    // and staged manifest blob is rolled back (`put == 1, delete == 1`, original manifest untouched).
    spy.reset();
    captured_rotate_bodies.lock().unwrap().clear();
    *proxy_action.lock().unwrap() = RotateProxyAction::InjectClassicalDevice {
        user_id: bob.user_id.clone(),
        device_id: "dev_rb_bob_legacy_race".to_owned(),
    };
    h.refresh_step_up(&state_alice, &alice).await;
    let race_pq_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            race_pq_err,
            DesktopError::Server {
                status: 409,
                ref code,
                ..
            } if code == "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
        ),
        "concurrent classical device under require_pq=true must hit server 409, got: {race_pq_err:?}"
    );
    {
        let bodies = captured_rotate_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["require_pq"], json!(true));
    }
    assert_eq!(spy.put_count(), 1);
    assert_eq!(spy.delete_count(), 1);
    assert!(!spy.deleted_ids().contains(&orig_manifest_blob_id));

    // Revoke the race-injected classical device before Case C.
    key_vault
        .revoke_device_key(
            &DeviceId::new("dev_rb_bob_legacy_race").unwrap(),
            h.clock.now(),
        )
        .await
        .unwrap();

    // Case C: Concurrent PQ device injected mid-rotate with `require_pq: false` ->
    // wire body omits `require_pq`, server returns 409 ROTATION_ROSTER_INCOMPLETE,
    // and staged manifest blob is rolled back (`put == 1, delete == 1`).
    spy.reset();
    captured_rotate_bodies.lock().unwrap().clear();
    *proxy_action.lock().unwrap() = RotateProxyAction::InjectPqDevice {
        user_id: bob.user_id.clone(),
        device_id: "dev_rb_bob_pq_race".to_owned(),
    };
    h.refresh_step_up(&state_alice, &alice).await;
    let roster_err = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            roster_err,
            DesktopError::Server {
                status: 409,
                ref code,
                ..
            } if code == "ROTATION_ROSTER_INCOMPLETE"
        ),
        "concurrent new PQ device must hit 409 ROTATION_ROSTER_INCOMPLETE, got: {roster_err:?}"
    );
    {
        let bodies = captured_rotate_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(bodies[0].get("require_pq").is_none() || bodies[0]["require_pq"] == json!(false));
    }
    assert_eq!(spy.put_count(), 1);
    assert_eq!(spy.delete_count(), 1);
    assert!(!spy.deleted_ids().contains(&orig_manifest_blob_id));

    // Case D: Non-definitive 503 on `POST /v1/keys/rotate` MUST RETAIN staged manifest blob!
    spy.reset();
    *proxy_action.lock().unwrap() = RotateProxyAction::Return503;
    h.refresh_step_up(&state_alice, &alice).await;
    let err_503 = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: false,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_503, DesktopError::Server { status: 503, .. }),
        "expected 503 error, got: {err_503:?}"
    );
    assert_eq!(spy.put_count(), 1);
    assert_eq!(
        spy.delete_count(),
        0,
        "non-definitive 5xx error MUST retain staged manifest blob"
    );

    // Case E: Clean retry succeeds (v1 -> v2, supersedes old manifest blob), and Editor Bob
    // opens the historical v1 document seamlessly via `manifest.key_chain`.
    spy.reset();
    h.refresh_step_up(&state_alice, &alice).await;
    let ok_rot = rotate_workspace_wkek_inner(
        &state_alice,
        RotateWorkspaceWkekRequest {
            workspace_id: ws_id.clone(),
            require_pq: true,
            confirm_revoked_signer: None,
            device_id: None,
            expected_session_id: Some(sid_alice),
        },
    )
    .await
    .unwrap();
    assert_eq!(ok_rot.previous_wk_version, 1);
    assert_eq!(ok_rot.new_wk_version, 2);
    assert_eq!(ok_rot.wrapped_device_count, 3); // Alice + Bob primary + Bob race PQ device
    assert_eq!(ok_rot.recipient_user_count, 2);
    assert!(ok_rot.all_pq_hybrid);
    assert!(!ok_rot.wkek_stale);
    assert_eq!(spy.put_count(), 1);
    assert!(
        spy.deleted_ids().contains(&orig_manifest_blob_id),
        "committed rotation must best-effort delete superseded manifest blob"
    );

    let state_bob = h.desktop_state(&bob.config_dir);
    let _sid_bob = h.login_desktop(&state_bob, &bob).await;
    let _ = state_bob
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(bob.passphrase.clone()),
            device_id: Some(bob.device_id.clone()),
        })
        .await
        .unwrap();
    let bob_open = state_bob
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id,
            resource_id: v1_doc_res_id,
            device_id: None,
            passphrase: None,
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .expect("Editor Bob must open historical v1 doc after WKEK v1->v2 rotation");
    let _ = state_bob.close_document_session(bob_open.document_session_id);
}
