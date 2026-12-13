//! Milestone 3 (ADR-005 Story 1) integration tests for `veil-desktop` RAM `unlocked_vault`
//! per-request `DPoP` signing under strict `VEIL_REQUIRE_DEVICE_POP=true` enforcement.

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

use chrono::{Duration, Utc};
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION_V3, ScriptedSecretInput,
    SecretText, SessionStore, VeilApiClient, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, UserId, WorkspaceId};
use veil_crypto::{KdfParams, MemoryLockPolicy, PurgeRegistry};
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, ListDocumentAccessRequest,
    ListWorkspaceEntriesRequest, LoginRequest, OpenDocumentSessionRequest,
    RevokeDocumentAccessRequest, SessionLifecycleStatus, ShareDocumentWithUserRequest,
    StorageBackendConfig, UnlockVaultRequest, VerifyTotpRequest,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, SecretBytes32, SecretString,
    ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "m3-dpop-desktop-bootstrap-token-32";

struct DpopDesktopHarness {
    server_url: String,
    clock: Arc<TestClock>,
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

impl DpopDesktopHarness {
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
        config.totp_max_attempts = 10;
        config.totp_rate_limit_window_secs = 180;
        config.require_pq_hybrid_kem = true;
        config.require_device_pop = true;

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
        let password = "AdminDesktopPassword!2026";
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
        let admin_cfg = self.work_dir.path().join("cfg_admin_desk_dpop");
        let admin_dev = DeviceId::new("dev_admin_desk_01").unwrap();
        let admin_pass = "AdminDeskDpopPass!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in =
                ScriptedSecretInput::from_stdin_lines(["AdminDesktopPassword!2026", &code]);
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

    fn desktop_state_with_clock(&self, config_dir: &Path, clock: CliClock) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: self.server_url.clone(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: StorageBackendConfig::NextcloudLocal { sync_root: None },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::Required,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                },
                clock,
            )
            .unwrap(),
        )
    }

    async fn login_desktop(
        &self,
        state: &DesktopAppState,
        user: &ProvisionedUser,
        unlock_vault: bool,
    ) {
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
async fn desktop_v3_dpop_enforced_ram_unlocked_vault_zero_extra_prompts_and_vault_locked_jit() {
    let h = DpopDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "alice_desk_dpop",
            "alice_desk@veil.test",
            "AliceDeskPw!2026",
            "dev_alice_desk_v3",
            "AliceDeskKs!2026",
        )
        .await;
    let bob = h
        .provision_user(
            "bob_desk_dpop",
            "bob_desk@veil.test",
            "BobDeskPw!2026",
            "dev_bob_desk_v3",
            "BobDeskKs!2026",
        )
        .await;

    // Seed workspace + restricted document via CLI under strict VEIL_REQUIRE_DEVICE_POP=true.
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
                "Desktop Strict DPoP WS",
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
    h.assign_workspace_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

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

    let staging = tempfile::tempdir().unwrap();
    let doc_path = staging.path().join("restricted_dpop.txt");
    fs::write(&doc_path, b"DESKTOP_STRICT_DPOP_PLAINTEXT").unwrap();
    h.advance_totp_window();
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let res_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc_path.display().to_string(),
                "--virtual-path",
                "/Board/StrictDpop.txt",
                "--restricted",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Boot fresh DesktopAppState for Alice (no CLI session reused; only encrypted v3 keystore on disk).
    let desktop_cfg = h.work_dir.path().join("desktop_alice_cfg");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice
            .config_dir
            .join("devices/dev_alice_desk_v3.keystore.json"),
        desktop_cfg.join("devices/dev_alice_desk_v3.keystore.json"),
    )
    .unwrap();

    let state = h.desktop_state_with_clock(&desktop_cfg, h.cli_clock());
    h.login_desktop(&state, &alice, false).await;
    h.refresh_step_up(&state, &alice).await;

    // 1. Before `unlock_vault`: calling `list_document_access` or `revoke_document_access`
    //    MUST return `DesktopError::VaultLocked` (code `vault_locked`) so `JitAuthCoordinator`
    //    prompts "Unlock Veil" cleanly without hitting a raw 401!
    let pre_list_err = state
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(pre_list_err, DesktopError::VaultLocked(_)),
        "expected VaultLocked before unlock_vault, got {pre_list_err:?}"
    );
    assert_eq!(pre_list_err.ipc_code(), "vault_locked");

    let pre_revoke_err = state
        .revoke_document_access(RevokeDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(pre_revoke_err, DesktopError::VaultLocked(_)),
        "expected VaultLocked on revoke before unlock_vault, got {pre_revoke_err:?}"
    );

    // 2. Unlock vault ONCE into RAM (`unlocked_vault`).
    let unlocked = state
        .unlock_vault(UnlockVaultRequest {
            passphrase: SecretText::new(alice.passphrase.clone()),
            device_id: Some(alice.device_id.clone()),
        })
        .await
        .unwrap();
    assert!(unlocked.vault_unlocked);

    // 3. ALL subsequent operations succeed under strict VEIL_REQUIRE_DEVICE_POP=true with
    //    ZERO extra passphrase prompts (`passphrase: None`)!
    let entries = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.entries.len(), 1);
    assert_eq!(entries.entries[0].virtual_path, "/Board/StrictDpop.txt");

    let opened = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(opened.virtual_path, "/Board/StrictDpop.txt");
    let _ = state.close_document_session(opened.document_session_id);

    // `list_document_access` signed with RAM `unlocked_vault`!
    let access_before = state
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(access_before.document_grants, []);

    // `share_document_with_user` signed with RAM `unlocked_vault` (all 8 server calls)!
    let shared = state
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();
    assert_eq!(shared.shared_envelopes, 1);
    assert_eq!(shared.pq_protected_devices, 1);

    // `revoke_document_access` signed with RAM `unlocked_vault`!
    let revoked = state
        .revoke_document_access(RevokeDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
        })
        .await
        .unwrap();
    assert!(revoked.revoked);
    assert_eq!(revoked.revoked_envelopes, 1);

    // 4. Silent `refresh_session` (`POST /v1/auth/refresh`) signs DPoP from RAM `unlocked_vault`
    //    with ZERO extra prompts, rotates tokens cleanly, and keeps working afterwards!
    h.clock.advance_secs(5);
    let refreshed = state.refresh_session().await.unwrap();
    assert_eq!(refreshed.status, SessionLifecycleStatus::Authenticated);
    assert!(refreshed.vault_unlocked);

    let opened_after_refresh = state
        .open_document_session(OpenDocumentSessionRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(opened_after_refresh.virtual_path, "/Board/StrictDpop.txt");

    // 5. `lock_session` purges both open document sessions and RAM `unlocked_vault` cleanly.
    let locked = state.lock_session();
    assert_eq!(locked.status, SessionLifecycleStatus::Locked);
    assert_eq!(locked.purged_document_sessions, 1);
    assert!(locked.purged_secret_targets >= 1);
    assert!(!state.session_state().vault_unlocked);

    let post_lock_err = state
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id,
            resource_id: res_id,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(post_lock_err, DesktopError::SessionLocked(_)),
        "expected SessionLocked after lock_session, got {post_lock_err:?}"
    );
}

#[tokio::test]
async fn desktop_dpop_clock_skew_recovers_cleanly_under_strict_pop() {
    let h = DpopDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "alice_desk_skew",
            "alice_desk_skew@veil.test",
            "AliceDeskSkewPw!2026",
            "dev_alice_desk_skew_v3",
            "AliceDeskSkewKs!2026",
        )
        .await;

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
                "Desktop Skew WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_workspace_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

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

    let desktop_cfg = h.work_dir.path().join("desktop_alice_skew_cfg");
    fs::create_dir_all(desktop_cfg.join("devices")).unwrap();
    fs::copy(
        alice
            .config_dir
            .join("devices/dev_alice_desk_skew_v3.keystore.json"),
        desktop_cfg.join("devices/dev_alice_desk_skew_v3.keystore.json"),
    )
    .unwrap();

    // Skew DesktopAppState clock +90 seconds ahead of veil-server (outside ±60s DPoP max skew,
    // while keeping 120s capability claims within local wall-clock validity).
    let server_clock = Arc::clone(&h.clock);
    let skewed_clock: CliClock = Arc::new(move || server_clock.now() + Duration::seconds(90));
    let state = h.desktop_state_with_clock(&desktop_cfg, skewed_clock);

    h.login_desktop(&state, &alice, true).await;
    h.refresh_step_up(&state, &alice).await;

    // First DPoP-protected call hits `401 DPOP_CLOCK_SKEW_EXCEEDED`, calibrates shared
    // `clock_offset_secs` via `server_time_utc`, retries once, and succeeds transparently!
    let entries = state
        .list_workspace_entries(ListWorkspaceEntriesRequest {
            workspace_id: ws_id.clone(),
            device_id: None,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(entries.entries, []);

    // Subsequent `list_document_access` and `refresh_session` inherit the shared calibrated offset
    // across shallow-cloned `VeilApiClient` instances and succeed on the very first attempt!
    let access = state
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: "res_placeholder_check".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(access.workspace_members.len(), 1);

    let refreshed = state.refresh_session().await.unwrap();
    assert_eq!(refreshed.status, SessionLifecycleStatus::Authenticated);

    // Also verify large -300s negative skew (client behind server) recovers cleanly on
    // DPoP-protected routes (`list_document_access` and `refresh_session`).
    let server_clock_big = Arc::clone(&h.clock);
    let big_skew_clock: CliClock =
        Arc::new(move || server_clock_big.now() - Duration::seconds(300));
    let big_skew_state = h.desktop_state_with_clock(&desktop_cfg, big_skew_clock);
    h.login_desktop(&big_skew_state, &alice, true).await;
    h.refresh_step_up(&big_skew_state, &alice).await;

    let access_big = big_skew_state
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id,
            resource_id: "res_placeholder_check".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(access_big.workspace_members.len(), 1);

    let refreshed_big = big_skew_state.refresh_session().await.unwrap();
    assert_eq!(refreshed_big.status, SessionLifecycleStatus::Authenticated);
}
