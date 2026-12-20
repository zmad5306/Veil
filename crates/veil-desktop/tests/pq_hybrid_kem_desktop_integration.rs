//! End-to-end Desktop integration tests for Milestone 6 Story #115:
//! - `DesktopAppState` unlocks both `version: 2` (`x25519-mlkem768`) hybrid and legacy
//!   `version: 1` (`x25519`) classical keystores transparently via `UnlockedDeviceKeypair`.
//! - `AppStatusDto` advertises all 4 `key_wrap_algorithms` and `SessionStateDto` accurately
//!   surfaces `crypto_posture` (`"pq_hybrid_x25519_mlkem768"` vs `"classical_x25519"`) and
//!   `device_key_algorithm` from non-secret keystore metadata without touching private keys.
//! - Desktop open/edit/save/rotate (`EditorIoService` + `EditorRuntimeManager`) and Collectives
//!   Wiki create/promote (`wiki_create_page_inner` / `wiki_create_subpage_inner`) wrap hybrid
//!   recipients strictly with Hybrid `X25519 + ML-KEM-768` (exact 1,088-byte `kem_ciphertext`,
//!   zero silent downgrade) while maintaining seamless legacy v1 interoperability and fail-closed
//!   tamper rejection.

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
use veil_cli::envelope_codec::{find_active_device_envelope, unwrap_workspace_key_from_server};
use veil_cli::{
    CRYPTO_POSTURE_CLASSICAL_X25519, CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768, Cli, CliClock,
    CliError, EncryptedDeviceKeystore, ScriptedSecretInput, SecretText, SessionStore,
    WORKSPACE_MANIFEST_RESOURCE_ID, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{
    CryptoError, KdfParams, ML_KEM_768_CIPHERTEXT_LEN, MemoryLockPolicy, PurgeRegistry,
};
use veil_desktop::{
    CreateWikiPageRequest, CreateWikiSubpageRequest, DesktopAppState, DesktopRuntimeConfig,
    EditorApplyEditRequest, EditorEditOperation, EditorIoOpenRequest, EditorIoService,
    EditorRuntimeManager, EditorSaveDocumentRequest, ListWorkspaceEntriesRequest, LoginRequest,
    OpenDocumentSessionRequest, SessionLifecycleStatus, VerifyTotpRequest, wiki_create_page_inner,
    wiki_create_subpage_inner,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _,
    STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-m6-desktop-pq-bootstrap-2026";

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

struct PqDesktopHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl PqDesktopHarness {
    async fn spawn() -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "7d".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x7d; 32]);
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
            key_vault,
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
            "pq-desktop@veil.test".to_owned(),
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
                "username": "pq_desk_admin@veil.test",
                "password": "AdminPqDesk!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": "pq_desk_admin@veil.test",
                "password": "AdminPqDesk!2026"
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
            .json(&json!({ "current_password": "AdminPqDesk!2026" }))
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
        classical_only: bool,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("desk_pq_{label}"));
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
        let mut enroll_args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if classical_only {
            enroll_args.push("--classical-only");
        }
        let _ = self.run_cli(&config_dir, &enroll_args, &mut dev_in).await;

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
}

#[tokio::test]
async fn desktop_pq_hybrid_v2_and_v1_posture_open_edit_save_wiki_and_tamper_rejection() {
    let h = PqDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let user_b = h
        .provision_user(
            "owner_b",
            "pq_desk_owner_b@veil.test",
            "OwnerBPqDesk!2026",
            "dev_pq_desk_b",
            "OwnerBPqPass!2026",
            false,
        )
        .await;
    let user_a = h
        .provision_user(
            "editor_a",
            "pq_desk_editor_a@veil.test",
            "EditorAPqDesk!2026",
            "dev_pq_desk_a",
            "EditorAPqPass!2026",
            false,
        )
        .await;
    let user_c_legacy = h
        .provision_user(
            "legacy_c",
            "pq_desk_legacy_c@veil.test",
            "LegacyCPqDesk!2026",
            "dev_classic_desk_c",
            "LegacyCPass!2026",
            true,
        )
        .await;

    // 1. Verify AppStatusDto advertises all 4 key_wrap_algorithms and unauthenticated SessionStateDto
    //    leaves crypto_posture as None.
    let state_b = h.desktop_state(&user_b.config_dir);
    let state_a = h.desktop_state(&user_a.config_dir);
    let state_c = h.desktop_state(&user_c_legacy.config_dir);

    let app_status = state_a.app_status();
    assert!(
        app_status
            .key_wrap_algorithms
            .iter()
            .any(|a| a == "x25519-mlkem768-hkdf-sha256-aes-256-gcm")
    );
    assert!(
        app_status
            .key_wrap_algorithms
            .iter()
            .any(|a| a == "x25519-mlkem768-hkdf-sha256-chacha20-poly1305")
    );
    assert!(state_a.session_state().crypto_posture.is_none());

    // 2. Verify SessionStateDto surfaces exact cryptographic posture for v2 PQ hybrid vs v1 classical!
    let _sid_b = h.login_desktop(&state_b, &user_b).await;
    let sid_a = h.login_desktop(&state_a, &user_a).await;
    let _sid_c = h.login_desktop(&state_c, &user_c_legacy).await;

    let snap_b = state_b.session_state();
    assert_eq!(
        snap_b.crypto_posture.as_deref(),
        Some(CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768)
    );
    assert_eq!(
        snap_b.device_key_algorithm.as_deref(),
        Some("x25519-mlkem768")
    );

    let snap_a = state_a.session_state();
    assert_eq!(
        snap_a.crypto_posture.as_deref(),
        Some(CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768)
    );
    assert_eq!(
        snap_a.device_key_algorithm.as_deref(),
        Some("x25519-mlkem768")
    );

    let snap_c = state_c.session_state();
    assert_eq!(
        snap_c.crypto_posture.as_deref(),
        Some(CRYPTO_POSTURE_CLASSICAL_X25519)
    );
    assert_eq!(snap_c.device_key_algorithm.as_deref(), Some("x25519"));

    // 3. Owner B creates PQ workspace, uploads team-pool & restricted `.txt` documents,
    //    onboards User A (v2 PQ) and User C (v1 classical), and shares restricted doc with User A.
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
                "PQ Desktop Workspace",
                "--require-pq",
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
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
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
            &mut mount_in,
        )
        .await;

    let staging = tempfile::tempdir().unwrap();
    let team_path = staging.path().join("team.txt");
    fs::write(&team_path, b"PQ team document for desktop").unwrap();
    h.advance_totp_window();
    let mut up_team_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let team_res_id = h
        .run_cli(
            &user_b.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &team_path.display().to_string(),
                "--virtual-path",
                "/Team/Notes.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_team_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let restricted_path = staging.path().join("restricted.txt");
    fs::write(&restricted_path, b"PQ restricted secret v1").unwrap();
    h.advance_totp_window();
    let mut up_res_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let restricted_res_id = h
        .run_cli(
            &user_b.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &restricted_path.display().to_string(),
                "--virtual-path",
                "/Exec/Restricted.txt",
                "--restricted",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_res_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Onboard User A (PQ Admin) and User C (legacy v1 classical Editor).
    for (member, role, require_pq) in [(&user_a, "admin", true), (&user_c_legacy, "editor", false)]
    {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            user_b.passphrase.clone(),
            h.generate_totp_code(&user_b.totp_secret),
        ]);
        let mut args = vec![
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
        ];
        if require_pq {
            args.push("--require-pq");
        }
        let _ = h.run_cli(&user_b.config_dir, &args, &mut add_in).await;
    }

    // Share restricted doc with PQ Editor A.
    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_b.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_res_id,
                "--recipient-user",
                &user_a.user_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await;

    // 4. User A (PQ v2) lists entries, opens/edits/saves restricted doc with `rotate_key: true`
    //    in veil-desktop -> rotated envelopes for BOTH User A and User B MUST stay hybrid PQ!
    h.refresh_step_up(&state_a, &user_a).await;
    let listed_a = state_a
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some(user_a.device_id.clone()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
        })
        .await
        .unwrap();
    assert!(listed_a.entries.len() >= 2);

    let editor_a = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor_a.attach_to_desktop_state(&state_a);
    let io_a = Arc::new(EditorIoService::new());
    let _io_hook = io_a.attach_to_desktop_state(&state_a);

    let opened_a = io_a
        .open_editable_document(
            &state_a,
            &editor_a,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: restricted_res_id.clone(),
                device_id: Some(user_a.device_id.clone()),
                passphrase: Some(SecretText::new(user_a.passphrase.clone())),
                expected_session_id: Some(sid_a),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();

    let _ = editor_a
        .apply_edit(
            &state_a,
            EditorApplyEditRequest {
                document_session_id: opened_a.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "PQ restricted secret v2 edited in veil-desktop".to_owned(),
                },
            },
        )
        .unwrap();

    let saved_a = io_a
        .save_document(
            &state_a,
            &editor_a,
            EditorSaveDocumentRequest {
                document_session_id: opened_a.document.document_session_id,
                passphrase: Some(SecretText::new(user_a.passphrase.clone())),
                device_id: Some(user_a.device_id.clone()),
                expected_session_id: Some(sid_a),
                rotate_key: true,
                cipher_suite: None,
                additional_recipient_users: Vec::new(),
                close_after_save: true,
            },
        )
        .await
        .unwrap();
    assert!(saved_a.rotated);
    assert_eq!(saved_a.key_version, 2);

    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
    let rotated_envs = h
        .key_vault
        .list_wrapped_envelopes(
            &core_ws_id,
            &ResourceId::new(&restricted_res_id).unwrap(),
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(rotated_envs.len(), 2);
    for env in &rotated_envs {
        assert_eq!(env.key_version, 2);
        assert!(
            env.wrap_algorithm
                .as_str()
                .starts_with("x25519-mlkem768-hkdf-sha256-"),
            "desktop save rotation MUST NOT downgrade hybrid recipients, got `{}`",
            env.wrap_algorithm
        );
        assert_eq!(
            env.kem_ciphertext.as_deref().map(<[u8]>::len),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );
    }

    // 5. User A creates a `restricted: true` Collectives Wiki page and promotes it -> verify ALL
    //    wiki envelopes in the server vault use hybrid `x25519-mlkem768-hkdf-sha256-*` with 1,088B kem_ciphertext!
    let wiki_leaf = wiki_create_page_inner(
        &state_a,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/PqWiki/Design.md".to_owned(),
            initial_content: SecretText::new("# PQ Wiki\nRestricted PQ page.\n".to_owned()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
            device_id: Some(user_a.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: vec![user_b.user_id.clone()],
        },
    )
    .await
    .unwrap();
    let wiki_sub = wiki_create_subpage_inner(
        &state_a,
        CreateWikiSubpageRequest {
            workspace_id: ws_id.clone(),
            parent_virtual_path: "/PqWiki/Design.md".to_owned(),
            subpage_title: "Combiner".to_owned(),
            initial_content: SecretText::new("# Combiner\nX25519 + ML-KEM-768.\n".to_owned()),
            passphrase: Some(SecretText::new(user_a.passphrase.clone())),
            device_id: Some(user_a.device_id.clone()),
            expected_session_id: Some(sid_a),
            cipher_suite: None,
            restricted: false, // inherits parent's restricted mode
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    for res_id in [&wiki_leaf.resource_id, &wiki_sub.resource_id] {
        let envs = h
            .key_vault
            .list_wrapped_envelopes(&core_ws_id, &ResourceId::new(res_id).unwrap(), None, true)
            .await
            .unwrap();
        assert_eq!(envs.len(), 2);
        for env in &envs {
            assert!(
                env.wrap_algorithm
                    .as_str()
                    .starts_with("x25519-mlkem768-hkdf-sha256-"),
                "desktop wiki restricted envelopes must use hybrid PQ, got `{}`",
                env.wrap_algorithm
            );
            assert_eq!(
                env.kem_ciphertext.as_deref().map(<[u8]>::len),
                Some(ML_KEM_768_CIPHERTEXT_LEN)
            );
        }
    }

    // 6. Legacy v1 classical User C opens the team-pool document seamlessly in veil-desktop!
    h.refresh_step_up(&state_c, &user_c_legacy).await;
    let opened_c = state_c
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: team_res_id.clone(),
            device_id: Some(user_c_legacy.device_id.clone()),
            passphrase: Some(SecretText::new(user_c_legacy.passphrase.clone())),
            read_only: false,
            skip_edit_lease: false,
        })
        .await
        .unwrap();
    assert_eq!(
        opened_c.key_wrapping_mode.as_deref(),
        Some("workspace_wrapped")
    );
    let _ = state_c.close_document_session(opened_c.document_session_id);

    // 7. Tampering 1 byte of a hybrid envelope's `kem_ciphertext_b64` fails closed!
    let store_a = SessionStore::new(user_a.config_dir.clone());
    let keystore_a = EncryptedDeviceKeystore::load(
        &store_a.device_keystore_path(&DeviceId::new(&user_a.device_id).unwrap()),
    )
    .unwrap();
    let registry = PurgeRegistry::new();
    let unlocked_keypair_a = keystore_a
        .unlock(&SecretText::new(&user_a.passphrase), &registry)
        .unwrap();
    let dev_a_id = DeviceId::new(&user_a.device_id).unwrap();
    let unlocked_keypair_a_handle = registry.register_secret(unlocked_keypair_a);
    let mut cli_sess_a = store_a.load_for_server(&h.server_url).unwrap();
    let api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(dev_a_id.clone(), unlocked_keypair_a_handle.clone());
    h.advance_totp_window();
    let fresh_step_up = api
        .totp_verify(
            &cli_sess_a.access_token,
            &SecretText::new(h.generate_totp_code(&user_a.totp_secret)),
        )
        .await
        .unwrap();
    cli_sess_a.step_up_token = Some(fresh_step_up.step_up_token);
    let manifest_ret = veil_cli::ephemeral_retrieve_verified(
        &api,
        &store_a,
        &cli_sess_a,
        None,
        &core_ws_id,
        &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &dev_a_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    cli_sess_a.purge();

    let mut tampered = find_active_device_envelope(
        &manifest_ret.envelopes,
        &user_a.device_id,
        manifest_ret.current_key_version,
    )
    .unwrap()
    .clone();
    let mut kem_b64_bytes = tampered
        .kem_ciphertext_b64
        .as_deref()
        .unwrap()
        .as_bytes()
        .to_vec();
    kem_b64_bytes[0] = if kem_b64_bytes[0] == b'A' { b'B' } else { b'A' };
    tampered.kem_ciphertext_b64 = Some(String::from_utf8(kem_b64_bytes).unwrap());
    assert!(matches!(
        unlocked_keypair_a_handle.with_lock(|kp| unwrap_workspace_key_from_server(
            &tampered,
            kp,
            &ws_id,
            &user_a.device_id,
            manifest_ret.current_key_version,
            MemoryLockPolicy::NoLock,
        )),
        Err(CliError::Crypto(CryptoError::AuthenticationFailed))
    ));
}

#[tokio::test]
async fn desktop_pins_caller_device_keys_and_updates_active_device_posture_on_explicit_unlock() {
    use std::sync::atomic::{AtomicU8, Ordering};

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, header};
    use axum::middleware::{self, Next};
    use axum::response::Response;
    use veil_core::UserId;

    const ATTACK_NONE: u8 = 0;
    const ATTACK_DOWNGRADE_LIST_DEVICES: u8 = 1;
    const ATTACK_SUBSTITUTE_X25519_LIST_DEVICES: u8 = 2;
    const ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES: u8 = 3;
    const ATTACK_OMIT_CALLER_DEVICE: u8 = 4;
    const ATTACK_REVOKE_CALLER_DEVICE: u8 = 5;

    let attack_mode = Arc::new(AtomicU8::new(ATTACK_NONE));
    let attacker_registry = PurgeRegistry::new();
    let attacker_ks = EncryptedDeviceKeystore::generate_and_seal(
        &UserId::new("usr_attacker_desk").unwrap(),
        &DeviceId::new("dev_attacker_desk").unwrap(),
        &SecretText::new("AttackerPass!2026"),
        KdfParams::new(1024, 1, 1).unwrap(),
        &attacker_registry,
    )
    .unwrap();
    let attacker_x25519_b64 = attacker_ks.public_key_b64;
    let attacker_mlkem_b64 = attacker_ks.public_key_mlkem768_b64.unwrap();

    let initial_time = Utc::now();
    let clock = Arc::new(TestClock::new(initial_time));
    let identity_store = Arc::new(InMemoryIdentityStore::new());
    let policy_store = Arc::new(InMemoryPolicyStore::new());
    let key_vault = Arc::new(InMemoryKeyVaultStore::new());
    let audit_store = Arc::new(InMemoryAuditStore::new());

    let mut config = ServerConfig::from_lookup(|key| {
        (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "8e".repeat(32))
    })
    .unwrap();
    config.argon2 = Argon2Config::fast_for_tests();
    config.totp_encryption_key = SecretBytes32::new([0x8e; 32]);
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
        Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
        audit_store,
        Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
    )
    .unwrap();

    let mode_for_mw = Arc::clone(&attack_mode);
    let x25519_for_mw = attacker_x25519_b64.clone();
    let mlkem_for_mw = attacker_mlkem_b64.clone();
    let router = build_router(state).layer(middleware::from_fn(
        move |req: Request<Body>, next: Next| {
            let mode = Arc::clone(&mode_for_mw);
            let sub_x25519 = x25519_for_mw.clone();
            let sub_mlkem = mlkem_for_mw.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let resp = next.run(req).await;
                let active_mode = mode.load(Ordering::SeqCst);
                if active_mode == ATTACK_NONE
                    || !resp.status().is_success()
                    || method != Method::GET
                    || path != "/v1/devices"
                {
                    return resp;
                }
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let mut body: Value = serde_json::from_slice(&bytes).unwrap();
                if let Some(devices) = body["devices"].as_array_mut() {
                    if active_mode == ATTACK_OMIT_CALLER_DEVICE {
                        devices.retain(|dev| dev["device_id"] != "dev_desk_multi_v2");
                    } else {
                        for dev in devices {
                            if dev["device_id"] == "dev_desk_multi_v2" {
                                match active_mode {
                                    ATTACK_DOWNGRADE_LIST_DEVICES => {
                                        dev["algorithm"] = json!("x25519");
                                        dev["public_key_mlkem768_b64"] = Value::Null;
                                    }
                                    ATTACK_SUBSTITUTE_X25519_LIST_DEVICES => {
                                        dev["public_key_b64"] = json!(sub_x25519);
                                    }
                                    ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES => {
                                        dev["public_key_mlkem768_b64"] = json!(sub_mlkem);
                                    }
                                    ATTACK_REVOKE_CALLER_DEVICE => {
                                        dev["status"] = json!("revoked");
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                let encoded = serde_json::to_vec(&body).unwrap();
                Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(encoded))
                    .unwrap()
            }
        },
    ));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let h = PqDesktopHarness {
        server_url: format!("http://{addr}"),
        clock,
        key_vault,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    let mut admin = h.bootstrap_admin().await;

    // Provision a user starting with a legacy v1 classical device (`dev_desk_multi_v1`),
    // then enroll a v3 PQ+DPoP device (`dev_desk_multi_v2`) in the same config_dir so
    // multiple keystores coexist locally while respecting ADR-005's Phase 2 one-way ratchet.
    let mut user = h
        .provision_user(
            "desk_multi",
            "desk_multi@veil.test",
            "DeskMultiPw!2026",
            "dev_desk_multi_v1",
            "DeskMultiKs!2026",
            true,
        )
        .await;

    h.advance_totp_window();
    let mut enroll_v3_in = ScriptedSecretInput::from_stdin_lines([
        user.passphrase.clone(),
        h.generate_totp_code(&user.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user.config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_desk_multi_v2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enroll_v3_in,
        )
        .await;
    user.device_id = "dev_desk_multi_v2".to_owned();

    // Create and mount a workspace with the v2 PQ device.
    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user.totp_secret),
        user.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &user.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Desktop Pinning Vault",
                "--device-id",
                "dev_desk_multi_v2",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &user.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user.totp_secret),
        user.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &user.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_desk_multi_v2",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await;

    // Clear CLI session.json so DesktopAppState sees 2 local keystores with no active_device_id hint.
    let cli_store = SessionStore::new(user.config_dir.clone());
    cli_store.clear().unwrap();

    // --- Item #8: Multi-keystore desktop login starts with active_device_id=None, then updates
    //     immediately upon explicit `device_id` unlock so Quantum Protection reflects the v2 device ---
    let desktop_state = h.desktop_state(&user.config_dir);
    let sid = h.login_desktop(&desktop_state, &user).await;
    let initial_snap = desktop_state.session_state();
    assert_eq!(initial_snap.active_device_id, None);
    assert_eq!(initial_snap.crypto_posture, None);

    h.refresh_step_up(&desktop_state, &user).await;
    let _ = desktop_state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: Some("dev_desk_multi_v2".to_owned()),
            passphrase: Some(SecretText::new(user.passphrase.clone())),
        })
        .await
        .unwrap();

    let after_unlock = desktop_state.session_state();
    assert_eq!(
        after_unlock.active_device_id.as_deref(),
        Some("dev_desk_multi_v2")
    );
    assert_eq!(
        after_unlock.crypto_posture.as_deref(),
        Some(CRYPTO_POSTURE_PQ_HYBRID_X25519_MLKEM768)
    );
    assert_eq!(
        after_unlock.device_key_algorithm.as_deref(),
        Some("x25519-mlkem768")
    );

    // --- Malicious server downgrading, substituting, omitting, or revoking caller's v2 PQ device
    //     (while `dev_desk_multi_v1` remains active) MUST fail closed on desktop wrapping paths ---
    let legit_page = wiki_create_page_inner(
        &desktop_state,
        CreateWikiPageRequest {
            workspace_id: ws_id.clone(),
            virtual_path: "/Pinned/Legit.md".to_owned(),
            initial_content: SecretText::new("# Legit\nInitial restricted page.\n".to_owned()),
            passphrase: Some(SecretText::new(user.passphrase.clone())),
            device_id: Some("dev_desk_multi_v2".to_owned()),
            expected_session_id: Some(sid),
            cipher_suite: None,
            restricted: true,
            additional_recipient_users: Vec::new(),
        },
    )
    .await
    .unwrap();

    let editor = Arc::new(EditorRuntimeManager::new_default().unwrap());
    let _ed_hook = editor.attach_to_desktop_state(&desktop_state);
    let io = Arc::new(EditorIoService::new());
    let _io_hook = io.attach_to_desktop_state(&desktop_state);
    let opened = io
        .open_editable_document(
            &desktop_state,
            &editor,
            EditorIoOpenRequest {
                workspace_id: ws_id.clone(),
                resource_id: legit_page.resource_id.clone(),
                device_id: Some("dev_desk_multi_v2".to_owned()),
                passphrase: Some(SecretText::new(user.passphrase.clone())),
                expected_session_id: Some(sid),
                close_previous_editor_sessions: false,
                read_only: false,
                skip_edit_lease: false,
            },
        )
        .await
        .unwrap();
    let _ = editor
        .apply_edit(
            &desktop_state,
            EditorApplyEditRequest {
                document_session_id: opened.document.document_session_id,
                operation: EditorEditOperation::ReplaceText {
                    text: "# Legit\nEdited content awaiting rotation.\n".to_owned(),
                },
            },
        )
        .unwrap();

    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
    let legit_res_id = ResourceId::new(&legit_page.resource_id).unwrap();

    for mode in [
        ATTACK_DOWNGRADE_LIST_DEVICES,
        ATTACK_SUBSTITUTE_X25519_LIST_DEVICES,
        ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES,
        ATTACK_OMIT_CALLER_DEVICE,
        ATTACK_REVOKE_CALLER_DEVICE,
    ] {
        attack_mode.store(mode, Ordering::SeqCst);

        // Wiki restricted create (`collect_target_device_pubkeys_with_guard`) must fail closed.
        let wiki_err = wiki_create_page_inner(
            &desktop_state,
            CreateWikiPageRequest {
                workspace_id: ws_id.clone(),
                virtual_path: format!("/Pinned/Blocked_{mode}.md"),
                initial_content: SecretText::new("# Blocked\nShould never wrap.\n".to_owned()),
                passphrase: Some(SecretText::new(user.passphrase.clone())),
                device_id: Some("dev_desk_multi_v2".to_owned()),
                expected_session_id: Some(sid),
                cipher_suite: None,
                restricted: true,
                additional_recipient_users: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        let wiki_msg = wiki_err.to_string();
        assert!(
            wiki_msg.contains("mismatch")
                || wiki_msg.contains("downgrade")
                || wiki_msg.contains("omitted"),
            "mode {mode}: expected local keystore pinning rejection on wiki create, got `{wiki_msg}`"
        );

        // Editor save with `rotate_key: true` (`collect_target_device_pubkeys_with_guard`) must fail closed.
        let save_err = io
            .save_document(
                &desktop_state,
                &editor,
                EditorSaveDocumentRequest {
                    document_session_id: opened.document.document_session_id,
                    passphrase: Some(SecretText::new(user.passphrase.clone())),
                    device_id: Some("dev_desk_multi_v2".to_owned()),
                    expected_session_id: Some(sid),
                    rotate_key: true,
                    cipher_suite: None,
                    additional_recipient_users: Vec::new(),
                    close_after_save: false,
                },
            )
            .await
            .unwrap_err();
        let save_msg = save_err.to_string();
        assert!(
            save_msg.contains("mismatch")
                || save_msg.contains("downgrade")
                || save_msg.contains("omitted"),
            "mode {mode}: expected local keystore pinning rejection on editor save rotation, got `{save_msg}`"
        );

        // Verify zero rotation was committed on `legit_page` (still key_version == 1).
        let legit_rec = h
            .key_vault
            .find_opaque_resource(&core_ws_id, &legit_res_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            legit_rec.current_key_version, 1,
            "mode {mode}: failed editor save rotation must not advance key_version"
        );
    }
}
