//! Requirement-driven, opaque-box 4-tier E2E CLI test suite for GitHub Story `#183`
//! (ADR-005 Story 2: Mandatory Stale-`WKEK` Epoch Enforcement, Atomic Roster-Complete
//! Rotation & Enhanced CLI Commands).
//!
//! Covers Features **F11** (`veil workspace status`, paginated `rotate-wkek`, `--require-pq`),
//! **F12** (enhanced `veil device revoke` affected stale workspaces & recovery commands),
//! and **F21** (end-to-end CLI verification) across Tiers 1–4 (20 tests total).
//!
//! All tests invoke the CLI strictly through its public in-process entrypoint
//! (`veil_cli::run_cli_with_io_and_clock` + `Cli::parse_from`) and public `VeilApiClient`
//! against a live ephemeral `veil-server` bound to loopback.

#![forbid(unsafe_code)]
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

use chrono::{DateTime, Utc};
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::envelope_codec::{
    find_active_device_envelope, unwrap_dek_with_workspace_key_from_server,
    unwrap_workspace_key_from_server, wrap_workspace_key_for_server,
};
use veil_cli::{
    Cli, CliClock, CliError, DEVICE_ID_HEADER, DPOP_HEADER, EncryptedDeviceKeystore,
    KEYSTORE_FORMAT_VERSION_V1, KEYSTORE_FORMAT_VERSION_V3, RecipientDevicePublicKey,
    ScriptedSecretInput, SecretText, SessionStore, VeilApiClient, WKEK_EPOCH_STATUS_ACTIVE,
    WKEK_EPOCH_STATUS_STALE, WKEK_STALE_REASON_DEVICE_REVOKED, WKEK_STALE_REASON_ENVELOPE_REVOKED,
    WKEK_STALE_REASON_MEMBER_ROLE_REVOKED, WORKSPACE_MANIFEST_RESOURCE_ID,
    run_cli_with_io_and_clock,
};
use veil_core::dpop::{
    DPOP_NONCE_LEN, build_http_dpop_transcript, encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, Ed25519SigningKey, HybridClientKeyPair, KdfParams, MemoryLockPolicy,
    OpaqueBlobName, PayloadKey, PurgeRegistry, SealedBlob, generate_symmetric_key,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, DeviceKeyStatus,
    DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture, HardwareIsolationPosture,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore as _, STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, TestClock,
    build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-story-183-cli-e2e-bootstrap-2026";

#[derive(Debug)]
struct CmdOutput {
    stdout: String,
    stderr: String,
}

impl CmdOutput {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|err| {
            panic!(
                "expected valid JSON stdout, got `{err}`\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

#[derive(Clone)]
struct AdminActor {
    config_dir: PathBuf,
    device_id: String,
    passphrase: String,
    totp_secret: String,
}

#[derive(Clone)]
struct EnrolledUser {
    user_id: String,
    email: String,
    password: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

#[derive(Clone, Copy)]
struct HarnessConfig {
    require_device_pop: bool,
    require_pq_hybrid_kem: bool,
    enforce_stale_wkek_on_revocation: bool,
    max_devices_per_user: usize,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        Self {
            require_device_pop: true,
            require_pq_hybrid_kem: false,
            enforce_stale_wkek_on_revocation: true,
            max_devices_per_user: 64,
        }
    }
}

struct Story183CliHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl Story183CliHarness {
    async fn spawn() -> Self {
        Self::spawn_with_config(HarnessConfig::default()).await
    }

    async fn spawn_with_config(cfg: HarnessConfig) -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::with_max_devices_per_user(
            cfg.max_devices_per_user,
        ));
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "6d".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x6d; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 50;
        config.totp_rate_limit_window_secs = 180;
        config.max_devices_per_user = cfg.max_devices_per_user;
        config.require_device_pop = cfg.require_device_pop;
        config.require_pq_hybrid_kem = cfg.require_pq_hybrid_kem;
        config.enforce_stale_wkek_on_revocation = cfg.enforce_stale_wkek_on_revocation;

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
            "story183@veil.test".to_owned(),
        );
        let now_u64 = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(now_u64)
    }

    async fn run_cli_text(
        &self,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut argv = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--sync-root".to_owned(),
            self.sync_root.path().display().to_string(),
        ];
        argv.extend(extra_args.iter().map(|s| (*s).to_owned()));

        let cli = Cli::parse_from(argv);
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let res = run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await;

        res.map(|()| CmdOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
            stderr: String::from_utf8(stderr_buf).unwrap(),
        })
    }

    async fn run_cli_json(
        &self,
        config_dir: &Path,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut args = Vec::with_capacity(extra_args.len() + 1);
        args.push("--json");
        args.extend_from_slice(extra_args);
        self.run_cli_text(config_dir, &args, input).await
    }

    async fn run_cli_without_storage(
        &self,
        config_dir: &Path,
        json_mode: bool,
        extra_args: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut argv = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
        ];
        if json_mode {
            argv.push("--json".to_owned());
        }
        argv.extend(extra_args.iter().map(|s| (*s).to_owned()));

        let cli = Cli::parse_from(argv);
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let res = run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await;

        res.map(|()| CmdOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
            stderr: String::from_utf8(stderr_buf).unwrap(),
        })
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "s183_admin@veil.test";
        let password = "AdminStrongPassword!2026";
        let device_id = "dev_s183_admin_dpop";
        let passphrase = "AdminDpopKeyPass!2026";

        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": email,
                "password": password
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let config_dir = self.work_dir.path().join("cfg_s183_admin_dpop");
        fs::create_dir_all(&config_dir).unwrap();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        self.run_cli_json(
            &config_dir,
            &["login", "--email", email, "--password-stdin"],
            &mut login_in,
        )
        .await
        .unwrap();

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll_out = self
            .run_cli_json(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut enroll_in,
            )
            .await
            .unwrap();
        let totp_secret = enroll_out.json()["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        self.run_cli_json(
            &config_dir,
            &["totp", "confirm", "--code-stdin"],
            &mut confirm_in,
        )
        .await
        .unwrap();

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        self.run_cli_json(
            &config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut dev_in,
        )
        .await
        .unwrap();

        AdminActor {
            config_dir,
            device_id: device_id.to_owned(),
            passphrase: passphrase.to_owned(),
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
        let store = SessionStore::new(admin.config_dir.clone());
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let dev_id = DeviceId::new(&admin.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let registry = PurgeRegistry::new();
        let kp_raw = ks
            .unlock_with_policy(
                &SecretText::new(admin.passphrase.clone()),
                &registry,
                MemoryLockPolicy::NoLock,
            )
            .unwrap();
        let kp_handle = registry.register_secret(kp_raw);
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(dev_id, kp_handle.clone());

        self.advance_totp_window();
        let step_up = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(self.generate_totp_code(&admin.totp_secret)),
            )
            .await
            .unwrap()
            .step_up_token;

        api.assign_workspace_role(
            &sess.access_token,
            Some(&step_up),
            &WorkspaceId::new(workspace_id).unwrap(),
            &UserId::new(user_id).unwrap(),
            role,
        )
        .await
        .unwrap();
        kp_handle.purge_now();
        sess.purge();
    }

    async fn admin_revoke_workspace_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        user_id: &str,
    ) {
        let store = SessionStore::new(admin.config_dir.clone());
        let mut sess = store.load_for_server(&self.server_url).unwrap();
        let dev_id = DeviceId::new(&admin.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&dev_id)).unwrap();
        let registry = PurgeRegistry::new();
        let kp_raw = ks
            .unlock_with_policy(
                &SecretText::new(admin.passphrase.clone()),
                &registry,
                MemoryLockPolicy::NoLock,
            )
            .unwrap();
        let kp_handle = registry.register_secret(kp_raw);
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock())
            .with_dpop_signer(dev_id, kp_handle.clone());

        self.advance_totp_window();
        let step_up = api
            .totp_verify(
                &sess.access_token,
                &SecretText::new(self.generate_totp_code(&admin.totp_secret)),
            )
            .await
            .unwrap()
            .step_up_token;

        api.revoke_workspace_role(
            &sess.access_token,
            Some(&step_up),
            &WorkspaceId::new(workspace_id).unwrap(),
            &UserId::new(user_id).unwrap(),
            None,
        )
        .await
        .unwrap();
        kp_handle.purge_now();
        sess.purge();
    }

    async fn enroll_user(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> EnrolledUser {
        self.enroll_user_with_mode(label, email, password, device_id, passphrase, false)
            .await
    }

    async fn enroll_user_with_mode(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
    ) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{label}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg_out = self
            .run_cli_json(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await
            .unwrap();
        let user_id = reg_out.json()["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        self.run_cli_json(
            &config_dir,
            &["login", "--email", email, "--password-stdin"],
            &mut login_in,
        )
        .await
        .unwrap();

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll_out = self
            .run_cli_json(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut enroll_in,
            )
            .await
            .unwrap();
        let totp_secret = enroll_out.json()["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        self.run_cli_json(
            &config_dir,
            &["totp", "confirm", "--code-stdin"],
            &mut confirm_in,
        )
        .await
        .unwrap();

        self.advance_totp_window();
        let dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let mut args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            args.push("--classical-only");
        }
        self.run_cli_json(&config_dir, &args, &mut dev_in)
            .await
            .unwrap();

        let ks_path = SessionStore::new(config_dir.clone())
            .device_keystore_path(&DeviceId::new(device_id).unwrap());
        let ks = EncryptedDeviceKeystore::load(&ks_path).unwrap();
        if classical_only {
            assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V1);
        } else {
            assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);
        }

        EnrolledUser {
            user_id,
            email: email.to_owned(),
            password: password.to_owned(),
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
        }
    }

    async fn enroll_extra_device(
        &self,
        user: &EnrolledUser,
        label: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
    ) -> PathBuf {
        let config_dir = self
            .work_dir
            .path()
            .join(format!("cfg_{label}_{device_id}"));
        fs::create_dir_all(&config_dir).unwrap();

        self.advance_totp_window();
        let mut login_in = ScriptedSecretInput::from_stdin_lines([
            user.password.clone(),
            self.generate_totp_code(&user.totp_secret),
        ]);
        self.run_cli_json(
            &config_dir,
            &[
                "login",
                "--email",
                &user.email,
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

        self.advance_totp_window();
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([
            passphrase.to_owned(),
            self.generate_totp_code(&user.totp_secret),
        ]);
        let mut args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if classical_only {
            args.push("--classical-only");
        }
        self.run_cli_json(&config_dir, &args, &mut dev_in)
            .await
            .unwrap();
        config_dir
    }

    async fn create_and_sync_workspace(
        &self,
        admin: &mut AdminActor,
        owner: &EnrolledUser,
        name: &str,
        workspace_id: Option<&str>,
    ) -> String {
        if let Some(ws_id) = workspace_id {
            self.assign_role(admin, ws_id, &owner.user_id, "owner")
                .await;
        }

        self.advance_totp_window();
        let mut create_in = ScriptedSecretInput::from_stdin_lines([
            self.generate_totp_code(&owner.totp_secret),
            owner.passphrase.clone(),
        ]);
        let mut args = vec![
            "workspace",
            "create",
            "--name",
            name,
            "--device-id",
            &owner.device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if let Some(ws_id) = workspace_id {
            args.push("--workspace-id");
            args.push(ws_id);
        }
        let created = self
            .run_cli_json(&owner.config_dir, &args, &mut create_in)
            .await
            .unwrap()
            .json();
        let ws_id = created["workspace_id"].as_str().unwrap().to_owned();

        if created["server_synced"] != json!(true) {
            self.assign_role(admin, &ws_id, &owner.user_id, "owner")
                .await;
            self.advance_totp_window();
            let mut mount_in = ScriptedSecretInput::from_stdin_lines([
                self.generate_totp_code(&owner.totp_secret),
                owner.passphrase.clone(),
            ]);
            let mounted = self
                .run_cli_json(
                    &owner.config_dir,
                    &[
                        "workspace",
                        "mount",
                        "--workspace-id",
                        &ws_id,
                        "--device-id",
                        &owner.device_id,
                        "--totp-stdin",
                        "--passphrase-stdin",
                    ],
                    &mut mount_in,
                )
                .await
                .unwrap()
                .json();
            assert_eq!(mounted["pending_envelope_synced"], json!(true));
        }

        ws_id
    }

    async fn add_member(
        &self,
        owner: &EnrolledUser,
        workspace_id: &str,
        member: &EnrolledUser,
        role: &str,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            self.generate_totp_code(&owner.totp_secret),
        ]);
        self.run_cli_json(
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
                "--device-id",
                &owner.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut input,
        )
        .await
    }

    async fn encrypt_doc(
        &self,
        actor: &EnrolledUser,
        workspace_id: &str,
        virtual_path: &str,
        fixture_name: &str,
        plaintext: &[u8],
    ) -> Result<CmdOutput, CliError> {
        let path = self.write_fixture(fixture_name, plaintext);
        let path_str = path.display().to_string();
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            actor.passphrase.clone(),
            self.generate_totp_code(&actor.totp_secret),
        ]);
        self.run_cli_json(
            &actor.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                workspace_id,
                "--input",
                &path_str,
                "--virtual-path",
                virtual_path,
                "--device-id",
                &actor.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut input,
        )
        .await
    }

    async fn update_doc(
        &self,
        actor: &EnrolledUser,
        workspace_id: &str,
        resource_id: &str,
        fixture_name: &str,
        plaintext: &[u8],
    ) -> Result<CmdOutput, CliError> {
        let path = self.write_fixture(fixture_name, plaintext);
        let path_str = path.display().to_string();
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            actor.passphrase.clone(),
            self.generate_totp_code(&actor.totp_secret),
        ]);
        self.run_cli_json(
            &actor.config_dir,
            &[
                "update",
                "--workspace-id",
                workspace_id,
                "--resource-id",
                resource_id,
                "--input",
                &path_str,
                "--device-id",
                &actor.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut input,
        )
        .await
    }

    async fn open_doc_inspect(
        &self,
        actor: &EnrolledUser,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            actor.passphrase.clone(),
            self.generate_totp_code(&actor.totp_secret),
        ]);
        self.run_cli_json(
            &actor.config_dir,
            &[
                "open",
                "--workspace-id",
                workspace_id,
                "--resource-id",
                resource_id,
                "--inspect-only",
                "--device-id",
                &actor.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut input,
        )
        .await
    }

    async fn list_workspace(
        &self,
        actor: &EnrolledUser,
        workspace_id: &str,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            actor.passphrase.clone(),
            self.generate_totp_code(&actor.totp_secret),
        ]);
        self.run_cli_json(
            &actor.config_dir,
            &[
                "list",
                "--workspace-id",
                workspace_id,
                "--device-id",
                &actor.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut input,
        )
        .await
    }

    async fn workspace_status(
        &self,
        actor: &EnrolledUser,
        workspace_id: &str,
        json_mode: bool,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            actor.passphrase.clone(),
            self.generate_totp_code(&actor.totp_secret),
        ]);
        let args = [
            "workspace",
            "status",
            "--workspace-id",
            workspace_id,
            "--device-id",
            &actor.device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if json_mode {
            self.run_cli_json(&actor.config_dir, &args, &mut input)
                .await
        } else {
            self.run_cli_text(&actor.config_dir, &args, &mut input)
                .await
        }
    }

    async fn revoke_device_cli(
        &self,
        caller: &EnrolledUser,
        target_device_id: &str,
        json_mode: bool,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            self.generate_totp_code(&caller.totp_secret),
            caller.passphrase.clone(),
        ]);
        let args = [
            "device",
            "revoke",
            "--device-id",
            target_device_id,
            "--caller-device-id",
            &caller.device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if json_mode {
            self.run_cli_json(&caller.config_dir, &args, &mut input)
                .await
        } else {
            self.run_cli_text(&caller.config_dir, &args, &mut input)
                .await
        }
    }

    async fn rotate_wkek_cli(
        &self,
        owner: &EnrolledUser,
        workspace_id: &str,
        require_pq: bool,
        json_mode: bool,
    ) -> Result<CmdOutput, CliError> {
        self.advance_totp_window();
        let mut input = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            self.generate_totp_code(&owner.totp_secret),
        ]);
        let mut args = vec![
            "workspace",
            "rotate-wkek",
            "--workspace-id",
            workspace_id,
            "--device-id",
            &owner.device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ];
        if require_pq {
            args.push("--require-pq");
        }
        if json_mode {
            self.run_cli_json(&owner.config_dir, &args, &mut input)
                .await
        } else {
            self.run_cli_text(&owner.config_dir, &args, &mut input)
                .await
        }
    }

    async fn owner_revoke_manifest_envelope_via_http_dpop(
        &self,
        owner: &EnrolledUser,
        workspace_id: &str,
        recipient_user_id: &str,
    ) -> Value {
        let store = SessionStore::new(owner.config_dir.clone());
        let mut session = store.load_for_server(&self.server_url).unwrap();
        let api = VeilApiClient::new(&self.server_url)
            .unwrap()
            .with_clock(self.cli_clock());

        self.advance_totp_window();
        let code = SecretText::new(self.generate_totp_code(&owner.totp_secret));
        let assertion = api.totp_verify(&session.access_token, &code).await.unwrap();
        let step_up_token = assertion.step_up_token;

        let owner_dev = DeviceId::new(&owner.device_id).unwrap();
        let ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&owner_dev)).unwrap();
        let registry = PurgeRegistry::new();
        let passphrase = SecretText::new(owner.passphrase.clone());
        let keypair = ks
            .unlock_with_policy(&passphrase, &registry, MemoryLockPolicy::NoLock)
            .unwrap();
        let keypair_handle = registry.register_secret(keypair);

        let path = format!(
            "/v1/workspaces/{workspace_id}/resources/{WORKSPACE_MANIFEST_RESOURCE_ID}/revoke"
        );
        let body_bytes = serde_json::to_vec(&json!({
            "recipient_user_id": recipient_user_id,
            "device_id": owner.device_id,
        }))
        .unwrap();

        let ts_unix_secs = self.clock.now().timestamp();
        let ts_str = ts_unix_secs.to_string();
        let mut nonce = [0u8; DPOP_NONCE_LEN];
        nonce[0] = 0xA7;
        nonce[1] = 0x5C;
        let nonce_b64 = encode_b64url_nopad(&nonce);

        let transcript = build_http_dpop_transcript(
            "POST",
            &path,
            owner.device_id.as_str(),
            &ts_str,
            &nonce_b64,
            session.access_token.expose_secret().as_bytes(),
            step_up_token.expose_secret().as_bytes(),
            &body_bytes,
        );
        let sig = keypair_handle
            .with_lock(|kp| kp.sign_ed25519(&transcript))
            .unwrap();
        keypair_handle.purge_now();
        let dpop_header = format_dpop_proof_header(ts_unix_secs, &nonce, &sig).unwrap();

        let resp = self
            .http
            .post(self.url(&path))
            .bearer_auth(session.access_token.expose_secret())
            .header(STEP_UP_HEADER, step_up_token.expose_secret())
            .header(DEVICE_ID_HEADER, owner.device_id.as_str())
            .header(DPOP_HEADER, dpop_header)
            .header("content-type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .unwrap();
        session.purge();
        let status = resp.status();
        let body_text = resp.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "manifest envelope revoke failed ({status}): {body_text}"
        );
        serde_json::from_str(&body_text).unwrap()
    }

    async fn seed_pq_devices_for_user(&self, user_id: &str, count: usize) {
        let uid = UserId::new(user_id).unwrap();
        let now = self.clock.now();
        for idx in 1..=count {
            let kp = HybridClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
            let dpop = Ed25519SigningKey::generate(MemoryLockPolicy::NoLock).unwrap();
            let rec = DevicePublicKeyRecord {
                device_id: DeviceId::new(format!("dev_bob_{idx:03}")).unwrap(),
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
            self.key_vault.register_device_key(rec).await.unwrap();
        }
    }

    fn write_fixture(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.work_dir.path().join(name);
        fs::write(&p, bytes).unwrap();
        p
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn assert_no_canary_leak(label: &str, haystack: &str, canaries: &[&str]) {
    for secret in canaries {
        assert!(
            !secret.is_empty(),
            "canary list must not contain empty strings"
        );
        assert!(
            !haystack.contains(secret),
            "SECRET LEAK DETECTED in {label}: output unexpectedly contained canary secret"
        );
    }
}

// ===========================================================================
// TIER 1 — Isolated Happy-Path Tests (C-T1.1 .. C-T1.8)
// ===========================================================================

/// **C-T1.1:** `veil workspace status` in human-readable text mode on an active workspace
/// reports `workspace_id`, `wk_version` (`1`), `active` status, and decrypted `manifest_revision`
/// (`>= 2`), omitting stale reason/timestamp/action guidance.
#[tokio::test]
async fn t1_cli_workspace_status_active_text_and_manifest_revision() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_1_alice",
            "t1_1_alice@veil.test",
            "AliceT11Pass!2026",
            "dev_t1_1_alice",
            "AliceT11Key!2026",
        )
        .await;
    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.1 Active Vault", None)
        .await;

    // Upload 1 document to bump manifest_revision from 1 to >= 2.
    h.encrypt_doc(
        &alice,
        &ws_id,
        "/Reports/Q4.txt",
        "t1_1_doc.txt",
        b"Q4 Active Status Report",
    )
    .await
    .unwrap();

    let status_out = h.workspace_status(&alice, &ws_id, false).await.unwrap();
    assert!(
        status_out.stdout.contains(&ws_id),
        "text status must include workspace_id `{ws_id}`:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains("wk_version:         1"),
        "text status must report wk_version 1:\n{}",
        status_out.stdout
    );
    assert!(
        status_out
            .stdout
            .contains(&format!("wkek_epoch_status:  {WKEK_EPOCH_STATUS_ACTIVE}")),
        "text status must report active epoch:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains("manifest_revision:  2"),
        "text status must report decrypted manifest_revision >= 2:\n{}",
        status_out.stdout
    );
    assert!(
        !status_out.stdout.contains("wkek_stale_reason"),
        "active status must omit wkek_stale_reason:\n{}",
        status_out.stdout
    );
    assert!(
        !status_out.stdout.contains("wkek_stale_since"),
        "active status must omit wkek_stale_since:\n{}",
        status_out.stdout
    );
    assert!(
        !status_out.stdout.contains("action_required"),
        "active status must omit action_required:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stderr.trim().is_empty(),
        "expected clean stderr on active text status, got: {}",
        status_out.stderr
    );
}

/// **C-T1.2:** `veil --json workspace status` emits the active JSON contract with
/// `workspace_id`, `wk_version == 1`, `wkek_epoch_status == "active"`, absent/null stale
/// metadata, and decrypted `manifest_revision >= 2`.
#[tokio::test]
async fn t1_cli_workspace_status_active_json_contract() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_2_alice",
            "t1_2_alice@veil.test",
            "AliceT12Pass!2026",
            "dev_t1_2_alice",
            "AliceT12Key!2026",
        )
        .await;
    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.2 JSON Active Vault", None)
        .await;

    h.encrypt_doc(
        &alice,
        &ws_id,
        "/Plans/roadmap.txt",
        "t1_2_doc.txt",
        b"Roadmap active JSON contract",
    )
    .await
    .unwrap();

    let status_out = h.workspace_status(&alice, &ws_id, true).await.unwrap();
    let json = status_out.json();

    assert_eq!(json["workspace_id"], json!(ws_id));
    assert_eq!(
        json["manifest_resource_id"],
        json!(WORKSPACE_MANIFEST_RESOURCE_ID)
    );
    assert_eq!(json["wk_version"], json!(1));
    assert_eq!(json["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert!(
        json.get("wkek_stale_reason").is_none() || json["wkek_stale_reason"].is_null(),
        "active JSON must not carry wkek_stale_reason: {json}"
    );
    assert!(
        json.get("wkek_stale_since").is_none() || json["wkek_stale_since"].is_null(),
        "active JSON must not carry wkek_stale_since: {json}"
    );
    assert_eq!(json["all_active_envelopes_pq_hybrid"], json!(true));
    assert_eq!(json["access_mode"], json!("editable"));
    let rev = json["manifest_revision"]
        .as_u64()
        .expect("manifest_revision must be a positive integer");
    assert!(rev >= 2, "expected manifest_revision >= 2, got {rev}");
}

/// **C-T1.3:** `veil workspace status` in text mode on a stale workspace displays `stale`,
/// `DEVICE_REVOKED`, the `RFC 3339` timestamp matching the server `TestClock` instant,
/// `wk_version == 1`, `manifest_revision`, and recovery guidance.
#[tokio::test]
async fn t1_cli_workspace_status_stale_text_with_reason_and_timestamp() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_3_alice",
            "t1_3_alice@veil.test",
            "AliceT13Pass!2026",
            "dev_t1_3_alice",
            "AliceT13Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t1_3_bob",
            "t1_3_bob@veil.test",
            "BobT13Pass!2026",
            "dev_t1_3_bob_1",
            "BobT13Key1!2026",
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_extra_device(&bob, "t1_3_bob", "dev_t1_3_bob_2", "BobT13Key2!2026", false)
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.3 Stale Text Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    // Advance clock once before revoke; revoke_device_cli advances 31s for TOTP, so capture after.
    let revoke_out = h
        .revoke_device_cli(&bob, "dev_t1_3_bob_2", true)
        .await
        .unwrap();
    let expected_stale_since = h.clock.now();
    assert_eq!(
        revoke_out.json()["affected_stale_workspace_ids"],
        json!([ws_id])
    );

    let status_out = h.workspace_status(&alice, &ws_id, false).await.unwrap();
    assert!(
        status_out
            .stdout
            .contains(&format!("wkek_epoch_status:  {WKEK_EPOCH_STATUS_STALE}")),
        "stale text status must show stale:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains(WKEK_STALE_REASON_DEVICE_REVOKED),
        "stale text status must show DEVICE_REVOKED:\n{}",
        status_out.stdout
    );
    assert!(
        status_out
            .stdout
            .contains(&expected_stale_since.to_rfc3339()),
        "stale text status must include RFC 3339 timestamp `{}`:\n{}",
        expected_stale_since.to_rfc3339(),
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains("wk_version:         1"),
        "stale text status must report wk_version 1:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains("manifest_revision:  1"),
        "stale text status must report manifest_revision:\n{}",
        status_out.stdout
    );
    assert!(
        status_out.stdout.contains(&format!(
            "veil workspace rotate-wkek --workspace-id {ws_id}"
        )),
        "stale Owner text status must include copy-pasteable rotate-wkek command:\n{}",
        status_out.stdout
    );
}

/// **C-T1.4:** `veil --json workspace status` on a stale workspace returns exact `stale`
/// JSON telemetry with `DEVICE_REVOKED`, parseable `DateTime<Utc>` matching `TestClock`,
/// and `manifest_revision >= 1`.
#[tokio::test]
async fn t1_cli_workspace_status_stale_json_contract() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_4_alice",
            "t1_4_alice@veil.test",
            "AliceT14Pass!2026",
            "dev_t1_4_alice",
            "AliceT14Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t1_4_bob",
            "t1_4_bob@veil.test",
            "BobT14Pass!2026",
            "dev_t1_4_bob_1",
            "BobT14Key1!2026",
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_extra_device(&bob, "t1_4_bob", "dev_t1_4_bob_2", "BobT14Key2!2026", false)
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.4 Stale JSON Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    h.revoke_device_cli(&bob, "dev_t1_4_bob_2", true)
        .await
        .unwrap();
    let expected_stale_since = h.clock.now();

    let status_out = h.workspace_status(&alice, &ws_id, true).await.unwrap();
    let json = status_out.json();

    assert_eq!(json["workspace_id"], json!(ws_id));
    assert_eq!(json["wk_version"], json!(1));
    assert_eq!(json["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_STALE));
    assert_eq!(
        json["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    let parsed_since = DateTime::parse_from_rfc3339(
        json["wkek_stale_since"]
            .as_str()
            .expect("wkek_stale_since must be an RFC 3339 string"),
    )
    .expect("wkek_stale_since must parse as RFC 3339")
    .with_timezone(&Utc);
    assert_eq!(
        parsed_since.timestamp(),
        expected_stale_since.timestamp(),
        "wkek_stale_since must match server TestClock instant"
    );
    assert!(
        json["manifest_revision"].as_u64().unwrap_or(0) >= 1,
        "manifest_revision must be >= 1: {json}"
    );
}

/// **C-T1.5:** `veil device revoke` in text mode reports the revoked device, lists the
/// affected stale workspace ID, and prints the exact copy-pasteable
/// `veil workspace rotate-wkek --workspace-id <ws_id>` command.
#[tokio::test]
async fn t1_cli_device_revoke_text_lists_affected_stale_workspaces_and_rotate_commands() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_5_alice",
            "t1_5_alice@veil.test",
            "AliceT15Pass!2026",
            "dev_t1_5_a1",
            "AliceT15Key1!2026",
        )
        .await;
    let _alice_dev2_cfg = h
        .enroll_extra_device(
            &alice,
            "t1_5_alice",
            "dev_t1_5_a2",
            "AliceT15Key2!2026",
            false,
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.5 Revoke Text Vault", None)
        .await;

    let revoke_out = h
        .revoke_device_cli(&alice, "dev_t1_5_a2", false)
        .await
        .unwrap();

    assert!(
        revoke_out.stdout.contains("Revoked device `dev_t1_5_a2`"),
        "stdout must report dev_t1_5_a2 revoked:\n{}",
        revoke_out.stdout
    );
    assert!(
        revoke_out.stdout.contains("status: revoked"),
        "stdout must report revoked status:\n{}",
        revoke_out.stdout
    );
    assert!(
        revoke_out.stdout.contains("Affected stale workspaces (1)"),
        "stdout must list affected stale workspace count:\n{}",
        revoke_out.stdout
    );
    assert!(
        revoke_out.stdout.contains(&format!("  - {ws_id}\n")),
        "stdout must list affected ws_id `{ws_id}`:\n{}",
        revoke_out.stdout
    );
    assert!(
        revoke_out.stdout.contains(&format!(
            "  veil workspace rotate-wkek --workspace-id {ws_id}\n"
        )),
        "stdout must print copy-pasteable rotate-wkek command:\n{}",
        revoke_out.stdout
    );
}

/// **C-T1.6:** `veil --json device revoke` returns `DeviceRevokeDto` with `device_id`,
/// `status == "revoked"`, `revoked_envelopes >= 1`, and `affected_stale_workspace_ids == [ws_id]`.
#[tokio::test]
async fn t1_cli_device_revoke_json_includes_affected_stale_workspace_ids() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_6_alice",
            "t1_6_alice@veil.test",
            "AliceT16Pass!2026",
            "dev_t1_6_a1",
            "AliceT16Key1!2026",
        )
        .await;
    let _alice_dev2_cfg = h
        .enroll_extra_device(
            &alice,
            "t1_6_alice",
            "dev_t1_6_a2",
            "AliceT16Key2!2026",
            false,
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.6 Revoke JSON Vault", None)
        .await;

    let revoke_out = h
        .revoke_device_cli(&alice, "dev_t1_6_a2", true)
        .await
        .unwrap();
    let json = revoke_out.json();

    assert_eq!(json["device_id"], json!("dev_t1_6_a2"));
    assert_eq!(json["status"], json!("revoked"));
    assert!(
        json["revoked_envelopes"].as_u64().unwrap_or(0) >= 1,
        "expected revoked_envelopes >= 1: {json}"
    );
    assert_eq!(json["affected_stale_workspace_ids"], json!([ws_id]));
}

/// **C-T1.7:** `veil workspace rotate-wkek` paginates across >200 active collaborator devices
/// (`205` active Bob `PQ` devices > server's `100` default and `200` max page cap), wraps all
/// `206` active devices atomically, and transitions the stale workspace back to `active` (`v2`).
#[tokio::test]
async fn t1_cli_rotate_wkek_recovers_stale_workspace_with_paginated_roster() {
    let h = Story183CliHarness::spawn_with_config(HarnessConfig {
        max_devices_per_user: 256,
        ..HarnessConfig::default()
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_7_alice",
            "t1_7_alice@veil.test",
            "AliceT17Pass!2026",
            "dev_t1_7_alice",
            "AliceT17Key!2026",
        )
        .await;
    let _alice_temp_cfg = h
        .enroll_extra_device(
            &alice,
            "t1_7_alice",
            "dev_t1_7_alice_temp",
            "AliceT17Temp!2026",
            false,
        )
        .await;
    let bob = h
        .enroll_user(
            "t1_7_bob",
            "t1_7_bob@veil.test",
            "BobT17Pass!2026",
            "dev_bob_000",
            "BobT17Key!2026",
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.7 Paginated 205 Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    // Register 204 additional active PQ devices for Bob (total = 205 Bob devices > 200 max page size).
    h.seed_pq_devices_for_user(&bob.user_id, 204).await;

    // Revoke Alice's temporary second device to transition ws_id -> stale.
    let rev_json = h
        .revoke_device_cli(&alice, "dev_t1_7_alice_temp", true)
        .await
        .unwrap()
        .json();
    assert_eq!(rev_json["affected_stale_workspace_ids"], json!([ws_id]));

    let rot_json = h
        .rotate_wkek_cli(&alice, &ws_id, false, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["workspace_id"], json!(ws_id));
    assert_eq!(rot_json["previous_wk_version"], json!(1));
    assert_eq!(rot_json["new_wk_version"], json!(2));
    assert_eq!(
        rot_json["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );
    assert_eq!(rot_json["wrapped_devices"], json!(206));
    assert_eq!(rot_json["stored_new_envelopes"], json!(206));

    let status_json = h
        .workspace_status(&alice, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        status_json["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );
    assert_eq!(status_json["wk_version"], json!(2));
    assert!(
        status_json.get("wkek_stale_reason").is_none()
            || status_json["wkek_stale_reason"].is_null(),
        "stale reason must clear after rotate-wkek: {status_json}"
    );
    assert!(
        status_json.get("wkek_stale_since").is_none() || status_json["wkek_stale_since"].is_null(),
        "stale since must clear after rotate-wkek: {status_json}"
    );
}

/// **C-T1.8:** `veil workspace rotate-wkek --require-pq` forwards `require_pq: true` and
/// succeeds cleanly on a `PQ`-only fleet, transitioning `stale -> active` at `wk_version == 2`.
#[tokio::test]
async fn t1_cli_rotate_wkek_require_pq_succeeds_for_pq_only_fleet() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t1_8_alice",
            "t1_8_alice@veil.test",
            "AliceT18Pass!2026",
            "dev_t1_8_alice",
            "AliceT18Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t1_8_bob",
            "t1_8_bob@veil.test",
            "BobT18Pass!2026",
            "dev_t1_8_bob_1",
            "BobT18Key1!2026",
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_extra_device(&bob, "t1_8_bob", "dev_t1_8_bob_2", "BobT18Key2!2026", false)
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T1.8 PQ Fleet Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    let rev = h
        .revoke_device_cli(&bob, "dev_t1_8_bob_2", true)
        .await
        .unwrap()
        .json();
    assert_eq!(rev["affected_stale_workspace_ids"], json!([ws_id]));

    let rot = h
        .rotate_wkek_cli(&alice, &ws_id, true, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot["previous_wk_version"], json!(1));
    assert_eq!(rot["new_wk_version"], json!(2));
    assert_eq!(rot["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert_eq!(rot["wrapped_devices"], json!(2));

    let st = h
        .workspace_status(&alice, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(st["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert_eq!(st["wk_version"], json!(2));
    assert_eq!(st["all_active_envelopes_pq_hybrid"], json!(true));
}

// ===========================================================================
// TIER 2 — Boundary, Edge & Negative Tests (C-T2.1 .. C-T2.7)
// ===========================================================================

/// **C-T2.1:** `veil workspace status` fails closed with zero panics for:
/// (a) unauthenticated caller (`NotAuthenticated`),
/// (b) authenticated non-member outsider (`403`), and
/// (c) authenticated user querying a nonexistent workspace (`403` / `404`).
#[tokio::test]
async fn t2_cli_workspace_status_unauthenticated_forbidden_and_missing_workspace() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_1_alice",
            "t2_1_alice@veil.test",
            "AliceT21Pass!2026",
            "dev_t2_1_alice",
            "AliceT21Key!2026",
        )
        .await;
    let carol = h
        .enroll_user(
            "t2_1_carol",
            "t2_1_carol@veil.test",
            "CarolT21Pass!2026",
            "dev_t2_1_carol",
            "CarolT21Key!2026",
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.1 Boundary Vault", None)
        .await;

    // (a) Unauthenticated empty config_dir -> CliError::NotAuthenticated.
    let empty_cfg = h.work_dir.path().join("cfg_t2_1_unauth");
    fs::create_dir_all(&empty_cfg).unwrap();
    let mut unauth_in = ScriptedSecretInput::from_stdin_lines(["unused"]);
    let unauth_err = h
        .run_cli_json(
            &empty_cfg,
            &["workspace", "status", "--workspace-id", &ws_id],
            &mut unauth_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(unauth_err, CliError::NotAuthenticated(_)),
        "expected NotAuthenticated for empty config_dir, got: {unauth_err:?}"
    );

    // (b) Authenticated outsider Carol -> Server 403.
    let outsider_err = h.workspace_status(&carol, &ws_id, true).await.unwrap_err();
    assert!(
        matches!(outsider_err, CliError::Server { status: 403, .. }),
        "expected 403 Forbidden for outsider Carol, got: {outsider_err:?}"
    );

    // (c) Authenticated Alice querying a nonexistent workspace -> Server 403 or 404.
    let missing_ws = "ws_00000000-0000-4000-8000-000000009999";
    let missing_err = h
        .workspace_status(&alice, missing_ws, true)
        .await
        .unwrap_err();
    assert!(
        matches!(
            missing_err,
            CliError::Server {
                status: 403 | 404,
                ..
            }
        ),
        "expected 403 or 404 for nonexistent workspace, got: {missing_err:?}"
    );
}

/// **C-T2.2:** `veil device revoke` cleanly handles both boundaries:
/// (a) 0 affected workspaces (`[]`, text omits all `rotate-wkek` instructions);
/// (b) 3 workspaces created in unsorted ID order + 1 unaffected workspace -> exact sorted
/// deduplicated list in JSON and sorted copy-pasteable `rotate-wkek` lines in text.
#[tokio::test]
async fn t2_cli_device_revoke_zero_vs_multiple_sorted_affected_workspaces() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_2_alice",
            "t2_2_alice@veil.test",
            "AliceT22Pass!2026",
            "dev_t2_2_a1",
            "AliceT22Key1!2026",
        )
        .await;

    // (a) Unused devices not in any workspace: test JSON and text modes.
    let _unused_json_cfg = h
        .enroll_extra_device(
            &alice,
            "t2_2_unused_json",
            "dev_t2_2_unused_json",
            "UnusedKey1!2026",
            false,
        )
        .await;
    let _unused_text_cfg = h
        .enroll_extra_device(
            &alice,
            "t2_2_unused_text",
            "dev_t2_2_unused_text",
            "UnusedKey2!2026",
            false,
        )
        .await;

    let rev_zero_json = h
        .revoke_device_cli(&alice, "dev_t2_2_unused_json", true)
        .await
        .unwrap()
        .json();
    assert_eq!(rev_zero_json["affected_stale_workspace_ids"], json!([]));
    assert_eq!(rev_zero_json["revoked_envelopes"], json!(0));

    let rev_zero_text = h
        .revoke_device_cli(&alice, "dev_t2_2_unused_text", false)
        .await
        .unwrap();
    assert!(
        !rev_zero_text.stdout.contains("veil workspace rotate-wkek"),
        "0 affected workspaces must omit rotate-wkek commands:\n{}",
        rev_zero_text.stdout
    );
    assert!(
        !rev_zero_text.stdout.contains("Affected stale workspaces"),
        "0 affected workspaces must omit Affected stale workspaces section:\n{}",
        rev_zero_text.stdout
    );

    // (b) Create ws_other BEFORE enrolling dev_multi_* so dev_multi_* is never wrapped in ws_other.
    let ws_other = "ws_00000000-0000-4000-8000-0000000000dd";
    let ws_c = "ws_00000000-0000-4000-8000-0000000000cc";
    let ws_a = "ws_00000000-0000-4000-8000-0000000000aa";
    let ws_b = "ws_00000000-0000-4000-8000-0000000000bb";

    h.create_and_sync_workspace(&mut admin, &alice, "Unaffected Vault", Some(ws_other))
        .await;

    let _multi_json_cfg = h
        .enroll_extra_device(
            &alice,
            "t2_2_multi_json",
            "dev_t2_2_multi_json",
            "MultiKey1!2026",
            false,
        )
        .await;
    let _multi_text_cfg = h
        .enroll_extra_device(
            &alice,
            "t2_2_multi_text",
            "dev_t2_2_multi_text",
            "MultiKey2!2026",
            false,
        )
        .await;

    // Create 3 workspaces in deliberately unsorted ID order: ws_c, ws_a, ws_b.
    h.create_and_sync_workspace(&mut admin, &alice, "Vault C", Some(ws_c))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "Vault A", Some(ws_a))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "Vault B", Some(ws_b))
        .await;

    // JSON check: sorted [ws_a, ws_b, ws_c], excluding ws_other.
    let rev_multi_json = h
        .revoke_device_cli(&alice, "dev_t2_2_multi_json", true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        rev_multi_json["affected_stale_workspace_ids"],
        json!([ws_a, ws_b, ws_c]),
        "affected_stale_workspace_ids must be sorted and exclude ws_other"
    );

    // Rotate ws_a, ws_b, ws_c back to active (v2 wraps dev_t2_2_a1 + dev_t2_2_multi_text).
    for ws in [ws_a, ws_b, ws_c] {
        h.rotate_wkek_cli(&alice, ws, false, true).await.unwrap();
    }

    // Text check on dev_t2_2_multi_text: all 3 rotate-wkek commands printed in sorted order, excluding ws_other.
    let rev_multi_text = h
        .revoke_device_cli(&alice, "dev_t2_2_multi_text", false)
        .await
        .unwrap();
    assert!(
        rev_multi_text
            .stdout
            .contains("Affected stale workspaces (3)"),
        "expected 3 affected stale workspaces:\n{}",
        rev_multi_text.stdout
    );
    assert!(
        !rev_multi_text.stdout.contains(ws_other),
        "unaffected workspace `{ws_other}` must not appear:\n{}",
        rev_multi_text.stdout
    );
    let cmd_a = format!("  veil workspace rotate-wkek --workspace-id {ws_a}");
    let cmd_b = format!("  veil workspace rotate-wkek --workspace-id {ws_b}");
    let cmd_c = format!("  veil workspace rotate-wkek --workspace-id {ws_c}");
    let pos_a = rev_multi_text
        .stdout
        .find(&cmd_a)
        .expect("missing rotate-wkek command for ws_a");
    let pos_b = rev_multi_text
        .stdout
        .find(&cmd_b)
        .expect("missing rotate-wkek command for ws_b");
    let pos_c = rev_multi_text
        .stdout
        .find(&cmd_c)
        .expect("missing rotate-wkek command for ws_c");
    assert!(
        pos_a < pos_b && pos_b < pos_c,
        "rotate-wkek commands must appear in sorted order (ws_a < ws_b < ws_c):\n{}",
        rev_multi_text.stdout
    );
}

/// **C-T2.3:** Self-revoking the active device clears `active_device_id` in `SessionStore`,
/// reports `affected_stale_workspace_ids`, and invalidates subsequent `workspace status` calls.
#[tokio::test]
async fn t2_cli_device_revoke_self_revocation_clears_active_device_and_invalidates_session() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_3_alice",
            "t2_3_alice@veil.test",
            "AliceT23Pass!2026",
            "dev_t2_3_only",
            "AliceT23Key!2026",
        )
        .await;
    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.3 Self-Revoke Vault", None)
        .await;

    let rev_json = h
        .revoke_device_cli(&alice, "dev_t2_3_only", true)
        .await
        .unwrap()
        .json();
    assert_eq!(rev_json["device_id"], json!("dev_t2_3_only"));
    assert_eq!(rev_json["status"], json!("revoked"));
    assert_eq!(rev_json["affected_stale_workspace_ids"], json!([ws_id]));

    // Reload local SessionStore and verify active_device_id was cleared to None.
    let session = SessionStore::new(alice.config_dir.clone())
        .load_for_server(&h.server_url)
        .unwrap();
    assert_eq!(
        session.active_device_id, None,
        "self-revocation must clear active_device_id in SessionStore"
    );

    // Subsequent `workspace status` without --device-id fails closed (missing active device).
    h.advance_totp_window();
    let mut no_dev_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let no_dev_err = h
        .run_cli_json(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut no_dev_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(no_dev_err, CliError::Config(_)),
        "expected CliError::Config when active_device_id is cleared, got: {no_dev_err:?}"
    );

    // Even with explicit --device-id dev_t2_3_only, the server rejects the revoked session/device.
    let explicit_err = h.workspace_status(&alice, &ws_id, true).await.unwrap_err();
    assert!(
        matches!(
            explicit_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "expected server 401/403 after self-revocation, got: {explicit_err:?}"
    );
}

/// **C-T2.4:** `rotate-wkek --require-pq` is blocked fail-closed when a collaborator holds an
/// active classical `x25519` device — verified at BOTH the CLI pre-flight layer AND directly
/// via `VeilApiClient::rotate_keys_checked_with_options(..., require_pq: true)` hitting server
/// `409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`.
#[tokio::test]
async fn t2_cli_rotate_wkek_require_pq_blocked_by_classical_device() {
    let h = Story183CliHarness::spawn_with_config(HarnessConfig {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_4_alice",
            "t2_4_alice@veil.test",
            "AliceT24Pass!2026",
            "dev_t2_4_alice_pq",
            "AliceT24Key!2026",
        )
        .await;
    let bob = h
        .enroll_user_with_mode(
            "t2_4_bob",
            "t2_4_bob@veil.test",
            "BobT24Pass!2026",
            "dev_t2_4_bob_legacy",
            "BobT24Key!2026",
            true, // classical x25519 v1
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.4 Mixed Fleet Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    // (a) CLI `rotate-wkek --require-pq` fails closed, preserving wk_version == 1.
    let cli_err = h
        .rotate_wkek_cli(&alice, &ws_id, true, true)
        .await
        .unwrap_err();
    assert!(
        matches!(cli_err, CliError::CapabilityDenied(_))
            || matches!(
                cli_err,
                CliError::Server {
                    status: 409,
                    ref code,
                    ..
                } if code == "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
            ),
        "expected CapabilityDenied or 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION, got: {cli_err:?}"
    );

    let st_after_cli = h
        .workspace_status(&alice, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(st_after_cli["wk_version"], json!(1));
    assert_eq!(
        st_after_cli["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );

    // (b) Direct `VeilApiClient::rotate_keys_checked_with_options(..., require_pq: true)`
    //     bypassing CLI pre-flight hits server `409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`
    //     naming Bob's opaque user_id/device_id.
    let store = SessionStore::new(alice.config_dir.clone());
    let mut session = store.load_for_server(&h.server_url).unwrap();
    let alice_dev = DeviceId::new(&alice.device_id).unwrap();
    let alice_ks = EncryptedDeviceKeystore::load(&store.device_keystore_path(&alice_dev)).unwrap();
    let alice_pk = RecipientDevicePublicKey::from_keystore(&alice_ks).unwrap();
    let registry = PurgeRegistry::new();
    let alice_kp_raw = alice_ks
        .unlock_with_policy(
            &SecretText::new(alice.passphrase.clone()),
            &registry,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
    let alice_kp = registry.register_secret(alice_kp_raw);

    let api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(alice_dev.clone(), alice_kp.clone());

    h.advance_totp_window();
    let step_up = api
        .totp_verify(
            &session.access_token,
            &SecretText::new(h.generate_totp_code(&alice.totp_secret)),
        )
        .await
        .unwrap()
        .step_up_token;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let bob_uid = UserId::new(&bob.user_id).unwrap();

    let bob_keys = api
        .get_all_user_device_public_keys(
            &session.access_token,
            Some(&step_up),
            &bob_uid,
            &core_ws,
            Some(&manifest_res),
            &alice_dev,
        )
        .await
        .unwrap();
    let bob_dev_dto = bob_keys
        .devices
        .iter()
        .find(|d| d.device_id == bob.device_id)
        .expect("Bob's classical device must be listed");
    let bob_pk = RecipientDevicePublicKey::from_user_device_dto(bob_dev_dto).unwrap();

    let candidate_wkek = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
    let env_alice = wrap_workspace_key_for_server(
        &candidate_wkek,
        &ws_id,
        &alice.user_id,
        &alice.device_id,
        CipherSuite::Aes256Gcm,
        2,
        &alice_pk,
        false,
    )
    .unwrap();
    let env_bob = wrap_workspace_key_for_server(
        &candidate_wkek,
        &ws_id,
        &bob.user_id,
        &bob.device_id,
        CipherSuite::Aes256Gcm,
        2,
        &bob_pk,
        false,
    )
    .unwrap();

    let server_err = api
        .rotate_keys_checked_with_options(
            &session.access_token,
            Some(&step_up),
            &core_ws,
            &manifest_res,
            OpaqueBlobName::random().as_str(),
            2,
            Some(1),
            &alice_dev,
            &[env_alice, env_bob],
            true, // require_pq = true!
        )
        .await
        .unwrap_err();
    session.purge();

    match server_err {
        CliError::Server {
            status: 409,
            code,
            message,
            ..
        } => {
            assert_eq!(code, "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION");
            assert!(
                message.contains(&bob.user_id) || message.contains(&bob.device_id),
                "409 message should identify blocking classical member/device, got: {message}"
            );
        }
        other => {
            panic!("expected Server 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION, got: {other:?}")
        }
    }
}

/// **C-T2.5:** Zero secrets, passphrases, passwords, TOTP secrets/codes, bearer/step-up
/// tokens, or document plaintext ever appear in `stdout`, `stderr`, or error strings across
/// `device revoke`, `workspace status`, and `rotate-wkek` (success + wrong-passphrase + forbidden).
#[tokio::test]
async fn t2_cli_zero_secrets_or_passphrases_in_stdout_stderr_and_errors() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let canary_password = "CANARY_ACCT_PASSWORD_99183!";
    let canary_passphrase = "CANARY_KEY_PASSPHRASE_99183!";
    let canary_wrong_passphrase = "CANARY_WRONG_PASSPHRASE_99183!";
    let canary_plaintext = "CANARY_DOC_PLAINTEXT_BODY_99183";

    let alice = h
        .enroll_user(
            "t2_5_alice",
            "t2_5_alice@veil.test",
            canary_password,
            "dev_t2_5_a1",
            canary_passphrase,
        )
        .await;
    let _a2_cfg = h
        .enroll_extra_device(&alice, "t2_5_a2", "dev_t2_5_a2", canary_passphrase, false)
        .await;
    let _a3_cfg = h
        .enroll_extra_device(&alice, "t2_5_a3", "dev_t2_5_a3", canary_passphrase, false)
        .await;
    let viewer = h
        .enroll_user(
            "t2_5_viewer",
            "t2_5_viewer@veil.test",
            "CANARY_VIEWER_PW_99183!",
            "dev_t2_5_viewer",
            "CANARY_VIEWER_KP_99183!",
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.5 Hygiene Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &viewer, "viewer")
        .await
        .unwrap();
    h.encrypt_doc(
        &alice,
        &ws_id,
        "/Secrets/canary.txt",
        "t2_5_canary.txt",
        canary_plaintext.as_bytes(),
    )
    .await
    .unwrap();

    let session = SessionStore::new(alice.config_dir.clone())
        .load_for_server(&h.server_url)
        .unwrap();
    let access_tok = session.access_token.expose_secret().to_owned();
    let refresh_tok = session.refresh_token.expose_secret().to_owned();
    let step_up_tok = session
        .step_up_token
        .as_ref()
        .map(|s| s.expose_secret().to_owned())
        .unwrap_or_default();

    let mut owned_canaries = vec![
        canary_password.to_owned(),
        canary_passphrase.to_owned(),
        canary_wrong_passphrase.to_owned(),
        canary_plaintext.to_owned(),
        alice.totp_secret.clone(),
        viewer.totp_secret.clone(),
        "CANARY_VIEWER_PW_99183!".to_owned(),
        "CANARY_VIEWER_KP_99183!".to_owned(),
        access_tok,
        refresh_tok,
    ];
    if !step_up_tok.is_empty() {
        owned_canaries.push(step_up_tok);
    }

    // 1. device revoke (text)
    h.advance_totp_window();
    let rev_text_code = h.generate_totp_code(&alice.totp_secret);
    let mut rev_text_in =
        ScriptedSecretInput::from_stdin_lines([rev_text_code.clone(), alice.passphrase.clone()]);
    let rev_text = h
        .run_cli_text(
            &alice.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                "dev_t2_5_a2",
                "--caller-device-id",
                &alice.device_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut rev_text_in,
        )
        .await
        .unwrap();
    let mut canaries: Vec<&str> = owned_canaries.iter().map(String::as_str).collect();
    canaries.push(&rev_text_code);
    assert_no_canary_leak("device revoke text stdout", &rev_text.stdout, &canaries);
    assert_no_canary_leak("device revoke text stderr", &rev_text.stderr, &canaries);

    // 2. device revoke (json)
    h.advance_totp_window();
    let rev_json_code = h.generate_totp_code(&alice.totp_secret);
    let mut rev_json_in =
        ScriptedSecretInput::from_stdin_lines([rev_json_code.clone(), alice.passphrase.clone()]);
    let rev_json = h
        .run_cli_json(
            &alice.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                "dev_t2_5_a3",
                "--caller-device-id",
                &alice.device_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut rev_json_in,
        )
        .await
        .unwrap();
    canaries.push(&rev_json_code);
    assert_no_canary_leak("device revoke json stdout", &rev_json.stdout, &canaries);
    assert_no_canary_leak("device revoke json stderr", &rev_json.stderr, &canaries);

    // 3. workspace status (text & json)
    let st_text = h.workspace_status(&alice, &ws_id, false).await.unwrap();
    assert_no_canary_leak("workspace status text stdout", &st_text.stdout, &canaries);
    assert_no_canary_leak("workspace status text stderr", &st_text.stderr, &canaries);

    let st_json = h.workspace_status(&alice, &ws_id, true).await.unwrap();
    assert_no_canary_leak("workspace status json stdout", &st_json.stdout, &canaries);
    assert_no_canary_leak("workspace status json stderr", &st_json.stderr, &canaries);

    // 4. rotate-wkek wrong-passphrase error
    h.advance_totp_window();
    let wrong_code = h.generate_totp_code(&alice.totp_secret);
    let mut wrong_in = ScriptedSecretInput::from_stdin_lines([
        canary_wrong_passphrase.to_owned(),
        wrong_code.clone(),
    ]);
    let wrong_err = h
        .run_cli_json(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                &alice.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut wrong_in,
        )
        .await
        .unwrap_err();
    canaries.push(&wrong_code);
    assert_no_canary_leak(
        "rotate-wkek wrong-passphrase Display",
        &wrong_err.to_string(),
        &canaries,
    );
    assert_no_canary_leak(
        "rotate-wkek wrong-passphrase Debug",
        &format!("{wrong_err:?}"),
        &canaries,
    );

    // 5. rotate-wkek forbidden error (Viewer)
    let forb_err = h
        .rotate_wkek_cli(&viewer, &ws_id, false, true)
        .await
        .unwrap_err();
    assert_no_canary_leak(
        "rotate-wkek forbidden Display",
        &forb_err.to_string(),
        &canaries,
    );
    assert_no_canary_leak(
        "rotate-wkek forbidden Debug",
        &format!("{forb_err:?}"),
        &canaries,
    );

    // 6. rotate-wkek success (text & json — rotate twice so both modes are scanned)
    let rot_text = h
        .rotate_wkek_cli(&alice, &ws_id, false, false)
        .await
        .unwrap();
    assert_no_canary_leak("rotate-wkek text stdout", &rot_text.stdout, &canaries);
    assert_no_canary_leak("rotate-wkek text stderr", &rot_text.stderr, &canaries);

    let rot_json = h
        .rotate_wkek_cli(&alice, &ws_id, false, true)
        .await
        .unwrap();
    assert_no_canary_leak("rotate-wkek json stdout", &rot_json.stdout, &canaries);
    assert_no_canary_leak("rotate-wkek json stderr", &rot_json.stderr, &canaries);
}

/// **C-T2.6:** `veil workspace status` succeeds gracefully when blind storage is completely
/// unconfigured (omitting `--sync-root`), returning authoritative server `WKEK` epoch
/// telemetry while omitting `manifest_revision`.
#[tokio::test]
async fn t2_cli_workspace_status_graceful_when_storage_unconfigured() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_6_alice",
            "t2_6_alice@veil.test",
            "AliceT26Pass!2026",
            "dev_t2_6_a1",
            "AliceT26Key1!2026",
        )
        .await;
    let _a2_cfg = h
        .enroll_extra_device(&alice, "t2_6_a2", "dev_t2_6_a2", "AliceT26Key2!2026", false)
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.6 No-Storage Vault", None)
        .await;
    h.revoke_device_cli(&alice, "dev_t2_6_a2", true)
        .await
        .unwrap();

    // JSON mode WITHOUT --sync-root.
    h.advance_totp_window();
    let mut json_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let json_out = h
        .run_cli_without_storage(
            &alice.config_dir,
            true,
            &[
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                &alice.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut json_in,
        )
        .await
        .unwrap();
    let j = json_out.json();
    assert_eq!(j["workspace_id"], json!(ws_id));
    assert_eq!(j["wk_version"], json!(1));
    assert_eq!(j["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_STALE));
    assert_eq!(
        j["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert!(
        j["wkek_stale_since"].is_string(),
        "wkek_stale_since must be present when stale: {j}"
    );
    assert!(
        j.get("manifest_revision").is_none() || j["manifest_revision"].is_null(),
        "manifest_revision must be omitted/null when storage is unconfigured: {j}"
    );

    // Text mode WITHOUT --sync-root.
    h.advance_totp_window();
    let mut text_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let text_out = h
        .run_cli_without_storage(
            &alice.config_dir,
            false,
            &[
                "workspace",
                "status",
                "--workspace-id",
                &ws_id,
                "--device-id",
                &alice.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut text_in,
        )
        .await
        .unwrap();
    assert!(
        text_out.stdout.contains("wkek_epoch_status:  stale"),
        "text status without storage must report stale:\n{}",
        text_out.stdout
    );
    assert!(
        text_out.stdout.contains(WKEK_STALE_REASON_DEVICE_REVOKED),
        "text status without storage must report DEVICE_REVOKED:\n{}",
        text_out.stdout
    );
    assert!(
        !text_out.stdout.contains("manifest_revision"),
        "text status without storage must omit manifest_revision:\n{}",
        text_out.stdout
    );
}

/// **C-T2.7:** Viewer can inspect `veil workspace status` read-only while stale, and
/// sequential revocations preserve the earliest `wkek_stale_reason` and `wkek_stale_since`
/// via `COALESCE` semantics (first `DEVICE_REVOKED` at `t1` is NOT overwritten by
/// `MEMBER_ROLE_REVOKED` at `t2 = t1 + 60s`).
#[tokio::test]
async fn t2_cli_workspace_status_viewer_readonly_and_earliest_stale_reason_preserved() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t2_7_alice",
            "t2_7_alice@veil.test",
            "AliceT27Pass!2026",
            "dev_t2_7_alice",
            "AliceT27Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t2_7_bob",
            "t2_7_bob@veil.test",
            "BobT27Pass!2026",
            "dev_t2_7_bob_1",
            "BobT27Key1!2026",
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_extra_device(&bob, "t2_7_bob", "dev_t2_7_bob_2", "BobT27Key2!2026", false)
        .await;
    let carol = h
        .enroll_user(
            "t2_7_carol",
            "t2_7_carol@veil.test",
            "CarolT27Pass!2026",
            "dev_t2_7_carol",
            "CarolT27Key!2026",
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T2.7 Coalesce Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();
    h.add_member(&alice, &ws_id, &carol, "viewer")
        .await
        .unwrap();

    // (1) First revocation at t1: Bob revokes dev_t2_7_bob_2 -> DEVICE_REVOKED.
    h.revoke_device_cli(&bob, "dev_t2_7_bob_2", true)
        .await
        .unwrap();
    let t1 = h.clock.now();

    // (2) Advance clock +60s (t2) and revoke Bob's workspace role -> MEMBER_ROLE_REVOKED must NOT overwrite t1/DEVICE_REVOKED.
    h.clock.advance_secs(60);
    let _role_rev = h
        .admin_revoke_workspace_role(&mut admin, &ws_id, &bob.user_id)
        .await;
    let t2 = h.clock.now();
    assert!(t2 > t1);

    // Viewer Carol inspects JSON status.
    let carol_json = h
        .workspace_status(&carol, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        carol_json["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        carol_json["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED),
        "earliest stale reason DEVICE_REVOKED must be preserved via COALESCE"
    );
    let reported_since = DateTime::parse_from_rfc3339(
        carol_json["wkek_stale_since"]
            .as_str()
            .expect("wkek_stale_since must be present"),
    )
    .unwrap()
    .with_timezone(&Utc);
    assert_eq!(
        reported_since.timestamp(),
        t1.timestamp(),
        "wkek_stale_since must preserve earliest timestamp t1, not t2"
    );
    assert_eq!(carol_json["access_mode"], json!("view_only"));

    // Viewer Carol inspects text status: read-only guidance without claiming caller can rotate directly.
    let carol_text = h.workspace_status(&carol, &ws_id, false).await.unwrap();
    assert!(
        carol_text.stdout.contains("access_mode:        view_only"),
        "viewer text status must report view_only:\n{}",
        carol_text.stdout
    );
    assert!(
        carol_text.stdout.contains(WKEK_STALE_REASON_DEVICE_REVOKED),
        "viewer text status must display preserved DEVICE_REVOKED:\n{}",
        carol_text.stdout
    );
    assert!(
        carol_text.stdout.contains("Owner or Admin runs"),
        "viewer text status should guide user to Owner or Admin:\n{}",
        carol_text.stdout
    );
}

// ===========================================================================
// TIER 3 — Cross-Feature Combination Tests (C-T3.1 .. C-T3.3)
// ===========================================================================

/// **C-T3.1:** Multi-workspace device revocation (`ws_a`, `ws_b` affected; `ws_c` isolated) ->
/// fail-closed `409 WKEK_EPOCH_STALE` on team-pool `encrypt` & `update` while `open` & `list`
/// remain preserved -> selective `rotate-wkek` recovers `ws_a` while `ws_b` stays `stale` ->
/// `encrypt`/`update` resume on `ws_a` and pre-rotation v1 documents stay readable via key chain.
#[tokio::test]
async fn t3_cli_multi_workspace_revoke_stale_gate_preserved_read_and_rotate_recovery() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t3_1_alice",
            "t3_1_alice@veil.test",
            "AliceT31Pass!2026",
            "dev_t3_1_alice",
            "AliceT31Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t3_1_bob",
            "t3_1_bob@veil.test",
            "BobT31Pass!2026",
            "dev_t3_1_bob_1",
            "BobT31Key1!2026",
        )
        .await;
    let _bob_dev2_cfg = h
        .enroll_extra_device(&bob, "t3_1_bob", "dev_t3_1_bob_2", "BobT31Key2!2026", false)
        .await;

    let ws_a = "ws_00000000-0000-4000-8000-00000000310a";
    let ws_b = "ws_00000000-0000-4000-8000-00000000310b";
    let ws_c = "ws_00000000-0000-4000-8000-00000000310c";

    h.create_and_sync_workspace(&mut admin, &alice, "WS A", Some(ws_a))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "WS B", Some(ws_b))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "WS C", Some(ws_c))
        .await;

    // Bob is Editor on ws_a and ws_b ONLY (NOT ws_c).
    h.add_member(&alice, ws_a, &bob, "editor").await.unwrap();
    h.add_member(&alice, ws_b, &bob, "editor").await.unwrap();

    // Seed docs in all 3 workspaces (two in ws_a: one to update later, one left untouched at v1).
    let doc_a_keep_v1_bytes = b"WS_A_HISTORICAL_V1_IMMUTABLE_PAYLOAD";
    let doc_a_edit_v1_bytes = b"WS_A_EDITABLE_V1_PAYLOAD";
    let doc_a_keep = h
        .encrypt_doc(
            &alice,
            ws_a,
            "/Docs/v1_keep.txt",
            "t3_1_a_keep.txt",
            doc_a_keep_v1_bytes,
        )
        .await
        .unwrap()
        .json();
    let doc_a_keep_res = doc_a_keep["resource_id"].as_str().unwrap().to_owned();

    let doc_a_edit = h
        .encrypt_doc(
            &alice,
            ws_a,
            "/Docs/v1_edit.txt",
            "t3_1_a_edit.txt",
            doc_a_edit_v1_bytes,
        )
        .await
        .unwrap()
        .json();
    let doc_a_edit_res = doc_a_edit["resource_id"].as_str().unwrap().to_owned();

    h.encrypt_doc(&alice, ws_b, "/Docs/b.txt", "t3_1_b.txt", b"WS_B_V1")
        .await
        .unwrap();
    h.encrypt_doc(&alice, ws_c, "/Docs/c.txt", "t3_1_c.txt", b"WS_C_V1")
        .await
        .unwrap();

    // Bob revokes dev_t3_1_bob_2 -> ws_a and ws_b become stale; ws_c stays active.
    let rev_json = h
        .revoke_device_cli(&bob, "dev_t3_1_bob_2", true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        rev_json["affected_stale_workspace_ids"],
        json!([ws_a, ws_b])
    );

    assert_eq!(
        h.workspace_status(&alice, ws_a, true).await.unwrap().json()["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        h.workspace_status(&alice, ws_b, true).await.unwrap().json()["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        h.workspace_status(&alice, ws_c, true).await.unwrap().json()["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );

    // On stale ws_a: encrypt & update fail with 409 WKEK_EPOCH_STALE.
    let enc_err = h
        .encrypt_doc(
            &bob,
            ws_a,
            "/Docs/blocked.txt",
            "t3_1_blocked.txt",
            b"BLOCKED_WHILE_STALE",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            enc_err,
            CliError::Server {
                status: 409,
                ref code,
                ..
            } if code == "WKEK_EPOCH_STALE"
        ),
        "encrypt on stale ws_a must fail with 409 WKEK_EPOCH_STALE, got: {enc_err:?}"
    );

    let upd_err = h
        .update_doc(
            &bob,
            ws_a,
            &doc_a_edit_res,
            "t3_1_upd_blocked.txt",
            b"BLOCKED_UPDATE_WHILE_STALE",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            upd_err,
            CliError::Server {
                status: 409,
                ref code,
                ..
            } if code == "WKEK_EPOCH_STALE"
        ),
        "update on stale ws_a must fail with 409 WKEK_EPOCH_STALE, got: {upd_err:?}"
    );

    // On stale ws_a: `open` and `list` SUCCEED!
    let opened_stale = h
        .open_doc_inspect(&bob, ws_a, &doc_a_keep_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        opened_stale["plaintext_sha256"],
        json!(sha256_hex(doc_a_keep_v1_bytes))
    );
    let listed_stale = h.list_workspace(&bob, ws_a).await.unwrap().json();
    assert_eq!(listed_stale["entries"].as_array().unwrap().len(), 2);

    // On active ws_c: encrypt SUCCEEDS unaffected!
    h.encrypt_doc(
        &alice,
        ws_c,
        "/Docs/c2.txt",
        "t3_1_c2.txt",
        b"WS_C_STILL_ACTIVE_WRITE",
    )
    .await
    .unwrap();

    // Alice selectively rotates ws_a ONLY -> ws_a becomes active (v2), ws_b remains stale (v1).
    let rot_a = h
        .rotate_wkek_cli(&alice, ws_a, false, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot_a["new_wk_version"], json!(2));
    assert_eq!(rot_a["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));

    let st_a = h.workspace_status(&alice, ws_a, true).await.unwrap().json();
    assert_eq!(st_a["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert_eq!(st_a["wk_version"], json!(2));

    let st_b = h.workspace_status(&alice, ws_b, true).await.unwrap().json();
    assert_eq!(st_b["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_STALE));
    assert_eq!(st_b["wk_version"], json!(1));

    // On recovered ws_a: encrypt & update resume, and untouched v1 doc stays readable via WKEK chain!
    let new_v2_bytes = b"WS_A_POST_ROTATION_V2_UPLOAD";
    let new_v2 = h
        .encrypt_doc(&bob, ws_a, "/Docs/v2_new.txt", "t3_1_v2.txt", new_v2_bytes)
        .await
        .unwrap()
        .json();
    let new_v2_res = new_v2["resource_id"].as_str().unwrap().to_owned();

    let updated_v2_bytes = b"WS_A_POST_ROTATION_UPDATED_DOC";
    h.update_doc(
        &bob,
        ws_a,
        &doc_a_edit_res,
        "t3_1_upd_ok.txt",
        updated_v2_bytes,
    )
    .await
    .unwrap();

    let read_old_v1 = h
        .open_doc_inspect(&bob, ws_a, &doc_a_keep_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        read_old_v1["plaintext_sha256"],
        json!(sha256_hex(doc_a_keep_v1_bytes))
    );
    let read_new_v2 = h
        .open_doc_inspect(&alice, ws_a, &new_v2_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        read_new_v2["plaintext_sha256"],
        json!(sha256_hex(new_v2_bytes))
    );
    let read_updated = h
        .open_doc_inspect(&alice, ws_a, &doc_a_edit_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        read_updated["plaintext_sha256"],
        json!(sha256_hex(updated_v2_bytes))
    );
}

/// **C-T3.2:** Both role revocation (`MEMBER_ROLE_REVOKED`) and manifest envelope revocation
/// (`ENVELOPE_REVOKED`) transition the workspace to `stale`, blocking `workspace add-member`
/// and team-pool `encrypt` with `409 WKEK_EPOCH_STALE` until `rotate-wkek` restores `active`.
#[tokio::test]
async fn t3_cli_role_and_envelope_revocation_stale_blocks_add_member_until_rotate_wkek() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t3_2_alice",
            "t3_2_alice@veil.test",
            "AliceT32Pass!2026",
            "dev_t3_2_alice",
            "AliceT32Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t3_2_bob",
            "t3_2_bob@veil.test",
            "BobT32Pass!2026",
            "dev_t3_2_bob",
            "BobT32Key!2026",
        )
        .await;
    let carol = h
        .enroll_user(
            "t3_2_carol",
            "t3_2_carol@veil.test",
            "CarolT32Pass!2026",
            "dev_t3_2_carol",
            "CarolT32Key!2026",
        )
        .await;

    // --- Part (a): Workspace 1 role revocation -> MEMBER_ROLE_REVOKED -> add-member blocked ---
    let ws_1 = h
        .create_and_sync_workspace(&mut admin, &alice, "T3.2 Role Revoke Vault", None)
        .await;
    h.add_member(&alice, &ws_1, &bob, "editor").await.unwrap();
    let doc1_bytes = b"WS1_EXISTING_DOC_BEFORE_ROLE_REVOKE";
    let doc1 = h
        .encrypt_doc(&alice, &ws_1, "/Shared/doc1.txt", "t3_2_d1.txt", doc1_bytes)
        .await
        .unwrap()
        .json();
    let doc1_res = doc1["resource_id"].as_str().unwrap().to_owned();

    h.admin_revoke_workspace_role(&mut admin, &ws_1, &bob.user_id)
        .await;

    let st1_stale = h
        .workspace_status(&alice, &ws_1, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st1_stale["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        st1_stale["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_MEMBER_ROLE_REVOKED)
    );

    // Pre-assign Carol's role or let add-member assign it; manifest share MUST fail with 409 WKEK_EPOCH_STALE!
    let add_err = h
        .add_member(&alice, &ws_1, &carol, "viewer")
        .await
        .unwrap_err();
    assert!(
        matches!(
            add_err,
            CliError::Server {
                status: 409,
                ref code,
                ..
            } if code == "WKEK_EPOCH_STALE"
        ),
        "add-member on role-revoked stale workspace must fail with 409 WKEK_EPOCH_STALE, got: {add_err:?}"
    );

    // Alice rotates WKEK -> ws_1 becomes active at wk_version == 2 (and Carol, whose role was already
    // assigned or now onboarded, can read existing v1 doc!).
    let rot1 = h
        .rotate_wkek_cli(&alice, &ws_1, false, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot1["new_wk_version"], json!(2));
    assert_eq!(rot1["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));

    let st1_active = h
        .workspace_status(&alice, &ws_1, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st1_active["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );
    assert_eq!(st1_active["wk_version"], json!(2));

    // Now onboard Carol after rotation: add-member succeeds cleanly at wk_version == 2 and
    // Carol reads the pre-rotation historical v1 document via the WKEK key chain!
    let add_carol = h
        .add_member(&alice, &ws_1, &carol, "viewer")
        .await
        .unwrap()
        .json();
    assert_eq!(add_carol["wk_version"], json!(2));
    assert_eq!(add_carol["shared_envelopes"], json!(1));

    let carol_open = h
        .open_doc_inspect(&carol, &ws_1, &doc1_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        carol_open["plaintext_sha256"],
        json!(sha256_hex(doc1_bytes))
    );

    // --- Part (b): Workspace 2 manifest envelope revocation -> ENVELOPE_REVOKED ---
    let ws_2 = h
        .create_and_sync_workspace(&mut admin, &alice, "T3.2 Envelope Revoke Vault", None)
        .await;
    h.add_member(&alice, &ws_2, &bob, "editor").await.unwrap();

    let env_rev = h
        .owner_revoke_manifest_envelope_via_http_dpop(&alice, &ws_2, &bob.user_id)
        .await;
    assert!(
        env_rev["revoked_envelopes"].as_u64().unwrap_or(0) >= 1,
        "manifest envelope revoke must revoke >= 1 envelope: {env_rev}"
    );

    let st2_stale = h
        .workspace_status(&alice, &ws_2, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st2_stale["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        st2_stale["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_ENVELOPE_REVOKED)
    );

    let enc2_err = h
        .encrypt_doc(
            &alice,
            &ws_2,
            "/Docs/blocked2.txt",
            "t3_2_b2.txt",
            b"BLOCKED_BY_ENVELOPE_REVOKE",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            enc2_err,
            CliError::Server {
                status: 409,
                ref code,
                ..
            } if code == "WKEK_EPOCH_STALE"
        ),
        "encrypt after ENVELOPE_REVOKED must fail with 409 WKEK_EPOCH_STALE, got: {enc2_err:?}"
    );

    let rot2 = h
        .rotate_wkek_cli(&alice, &ws_2, false, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot2["new_wk_version"], json!(2));
    assert_eq!(rot2["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));

    let st2_active = h
        .workspace_status(&alice, &ws_2, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st2_active["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );
    h.encrypt_doc(
        &alice,
        &ws_2,
        "/Docs/resumed2.txt",
        "t3_2_r2.txt",
        b"RESUMED_AFTER_ROTATE",
    )
    .await
    .unwrap();
}

/// **C-T3.3:** Paginated >200-device member roster (`205` active Bob `PQ` devices) rotates
/// cleanly via `veil workspace rotate-wkek` without `409 ROTATION_ROSTER_INCOMPLETE`, and
/// last-page device `#205` (`dev_bob_pg_205`) cryptographically unwraps `WKEK` v2 from
/// `veil-server` and decrypts a newly uploaded v2 team-pool document!
#[tokio::test]
async fn t3_cli_paginated_multi_device_member_roster_rotate_wkek_and_last_page_decrypt() {
    let h = Story183CliHarness::spawn_with_config(HarnessConfig {
        max_devices_per_user: 256,
        ..HarnessConfig::default()
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t3_3_alice",
            "t3_3_alice@veil.test",
            "AliceT33Pass!2026",
            "dev_t3_3_alice",
            "AliceT33Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t3_3_bob",
            "t3_3_bob@veil.test",
            "BobT33Pass!2026",
            "dev_bob_000",
            "BobT33Key0!2026",
        )
        .await;
    // Extra Bob device that will be revoked to trigger stale state.
    let _bob_rev_cfg = h
        .enroll_extra_device(
            &bob,
            "t3_3_bob_rev",
            "dev_bob_extra_rev",
            "BobT33Rev!2026",
            false,
        )
        .await;

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "T3.3 Paginated Decrypt Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob, "editor").await.unwrap();

    // Seed 203 additional active PQ devices (`dev_bob_001`..`dev_bob_203`), then enroll real v3
    // last-page device `dev_bob_pg_205` (lexicographically AFTER `dev_bob_203`!) so Bob has:
    //   `dev_bob_000` (1) + `dev_bob_001..=203` (203) + `dev_bob_pg_205` (1) = 205 active devices
    //   after `dev_bob_extra_rev` is revoked!
    h.seed_pq_devices_for_user(&bob.user_id, 203).await;
    let bob_last_page_pass = "BobT33LastPage!2026";
    let bob_last_page_cfg = h
        .enroll_extra_device(
            &bob,
            "t3_3_bob_pg_205",
            "dev_bob_pg_205",
            bob_last_page_pass,
            false,
        )
        .await;

    // Revoke `dev_bob_extra_rev` -> workspace becomes stale.
    let rev = h
        .revoke_device_cli(&bob, "dev_bob_extra_rev", true)
        .await
        .unwrap()
        .json();
    assert_eq!(rev["affected_stale_workspace_ids"], json!([ws_id]));

    // Alice rotates WKEK: paginates all >200 Bob devices, wraps all 206 active devices atomically.
    let rot = h
        .rotate_wkek_cli(&alice, &ws_id, false, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot["previous_wk_version"], json!(1));
    assert_eq!(rot["new_wk_version"], json!(2));
    assert_eq!(rot["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert_eq!(rot["wrapped_devices"], json!(206));
    assert_eq!(rot["stored_new_envelopes"], json!(206));

    // Alice uploads a brand-new v2 team-pool document.
    let v2_plaintext = b"PAGINATED_LAST_PAGE_DEVICE_205_V2_SECRET_PAYLOAD";
    let uploaded = h
        .encrypt_doc(
            &alice,
            &ws_id,
            "/Paginated/v2_secret.txt",
            "t3_3_v2.txt",
            v2_plaintext,
        )
        .await
        .unwrap()
        .json();
    let v2_res_id = uploaded["resource_id"].as_str().unwrap().to_owned();

    // 1. Direct cryptographic verification from `dev_bob_pg_205`:
    //    Retrieve manifest via VeilApiClient (DPoP-signed by dev_bob_pg_205), unwrap WKEK v2,
    //    retrieve v2 doc's workspace_wrapped_dek, unwrap DEK v2, and open SealedBlob!
    let lp_store = SessionStore::new(bob_last_page_cfg.clone());
    let mut lp_session = lp_store.load_for_server(&h.server_url).unwrap();
    let lp_dev = DeviceId::new("dev_bob_pg_205").unwrap();
    let lp_ks = EncryptedDeviceKeystore::load(&lp_store.device_keystore_path(&lp_dev)).unwrap();
    let registry = PurgeRegistry::new();
    let lp_kp_raw = lp_ks
        .unlock_with_policy(
            &SecretText::new(bob_last_page_pass.to_owned()),
            &registry,
            MemoryLockPolicy::NoLock,
        )
        .unwrap();
    let lp_kp = registry.register_secret(lp_kp_raw);

    let api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(lp_dev.clone(), lp_kp.clone());

    h.advance_totp_window();
    let step_up = api
        .totp_verify(
            &lp_session.access_token,
            &SecretText::new(h.generate_totp_code(&bob.totp_secret)),
        )
        .await
        .unwrap()
        .step_up_token;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let manifest_res = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let ex_manifest = api
        .create_exchange_session(
            &lp_session.access_token,
            Some(&step_up),
            &core_ws,
            &manifest_res,
            &lp_dev,
            None,
        )
        .await
        .unwrap();
    let manifest_resp = api
        .retrieve_key_envelopes(
            &lp_session.access_token,
            Some(&step_up),
            &core_ws,
            &manifest_res,
            &lp_dev,
            ex_manifest.exchange_session_id,
            &ex_manifest.retrieval_nonce,
            None,
        )
        .await
        .unwrap();
    assert_eq!(manifest_resp.current_key_version, 2);
    assert_eq!(
        manifest_resp.wkek_epoch_status.as_deref(),
        Some(WKEK_EPOCH_STATUS_ACTIVE)
    );

    let lp_env = find_active_device_envelope(&manifest_resp.envelopes, "dev_bob_pg_205", 2)
        .expect("last-page device dev_bob_pg_205 must hold an active WKEK v2 envelope");
    let (wkek_v2, _wkek_cipher) = lp_kp
        .with_lock(|kp| {
            unwrap_workspace_key_from_server(
                lp_env,
                kp,
                &ws_id,
                "dev_bob_pg_205",
                2,
                MemoryLockPolicy::NoLock,
            )
        })
        .unwrap();

    let doc_res = ResourceId::new(&v2_res_id).unwrap();
    let ex_doc = api
        .create_exchange_session(
            &lp_session.access_token,
            Some(&step_up),
            &core_ws,
            &doc_res,
            &lp_dev,
            None,
        )
        .await
        .unwrap();
    let doc_resp = api
        .retrieve_key_envelopes(
            &lp_session.access_token,
            Some(&step_up),
            &core_ws,
            &doc_res,
            &lp_dev,
            ex_doc.exchange_session_id,
            &ex_doc.retrieval_nonce,
            None,
        )
        .await
        .unwrap();
    let wwd = doc_resp
        .workspace_wrapped_dek
        .as_ref()
        .expect("v2 team-pool document must have workspace_wrapped_dek");
    assert_eq!(wwd.wk_version, 2);

    let (dek_buf, _) = unwrap_dek_with_workspace_key_from_server(
        wwd,
        &wkek_v2,
        &ws_id,
        &v2_res_id,
        doc_resp.current_key_version,
        2,
        MemoryLockPolicy::NoLock,
    )
    .unwrap();
    let dek_key = PayloadKey::from_secret_buffer(dek_buf).unwrap();

    let blob_path = h
        .sync_root
        .path()
        .join("Veil")
        .join(&ws_id)
        .join(&doc_resp.current_blob_id);
    let blob_bytes = fs::read(&blob_path).unwrap();
    let sealed = SealedBlob {
        workspace_id: veil_crypto::WorkspaceId::parse(&ws_id).unwrap(),
        blob_name: OpaqueBlobName::parse(&doc_resp.current_blob_id).unwrap(),
        bytes: blob_bytes,
    };
    let (_meta, decrypted_pt) = sealed.open(&dek_key, v2_res_id.as_bytes()).unwrap();
    assert_eq!(decrypted_pt.try_as_slice().unwrap(), v2_plaintext);

    lp_kp.purge_now();
    lp_session.purge();

    // 2. Also confirm full CLI `veil open --inspect-only` works from `dev_bob_pg_205`.
    h.advance_totp_window();
    let mut open_in = ScriptedSecretInput::from_stdin_lines([
        bob_last_page_pass.to_owned(),
        h.generate_totp_code(&bob.totp_secret),
    ]);
    let cli_opened = h
        .run_cli_json(
            &bob_last_page_cfg,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &v2_res_id,
                "--inspect-only",
                "--device-id",
                "dev_bob_pg_205",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(
        cli_opened["plaintext_sha256"],
        json!(sha256_hex(v2_plaintext))
    );
}

// ===========================================================================
// TIER 4 — Real-World Multi-Actor CLI Scenarios (C-T4.1 .. C-T4.2)
// ===========================================================================

/// **C-T4.1:** IT Admin CLI Incident Response — Bob's travel laptop is stolen across shared
/// `Finance` and `Engineering` workspaces while Alice also owns `Personal`. Covers device
/// revocation guidance, multi-workspace status audit, stale write gating, preserved Viewer
/// reads, unaffected workspace continuity, `rotate-wkek` recovery, historical v1 + new v2
/// reads, and permanent lockout of the stolen laptop.
#[tokio::test]
async fn t4_cli_it_admin_incident_response_lost_laptop_audit_and_recovery() {
    let h = Story183CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t4_1_alice",
            "t4_1_alice@veil.test",
            "AliceT41Pass!2026",
            "dev_t4_1_alice",
            "AliceT41Key!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "t4_1_bob",
            "t4_1_bob@veil.test",
            "BobT41Pass!2026",
            "dev_bob_work",
            "BobT41Work!2026",
        )
        .await;
    let bob_lost_pass = "BobT41Lost!2026";
    let bob_lost_cfg = h
        .enroll_extra_device(&bob, "t4_1_bob_lost", "dev_bob_lost", bob_lost_pass, false)
        .await;
    let carol = h
        .enroll_user(
            "t4_1_carol",
            "t4_1_carol@veil.test",
            "CarolT41Pass!2026",
            "dev_t4_1_carol",
            "CarolT41Key!2026",
        )
        .await;

    let ws_fin = "ws_00000000-0000-4000-8000-000000004101";
    let ws_eng = "ws_00000000-0000-4000-8000-000000004102";
    let ws_pers = "ws_00000000-0000-4000-8000-000000004103";

    h.create_and_sync_workspace(&mut admin, &alice, "Finance", Some(ws_fin))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "Engineering", Some(ws_eng))
        .await;
    h.create_and_sync_workspace(&mut admin, &alice, "Personal", Some(ws_pers))
        .await;

    for ws in [ws_fin, ws_eng] {
        h.add_member(&alice, ws, &bob, "editor").await.unwrap();
        h.add_member(&alice, ws, &carol, "viewer").await.unwrap();
    }

    let fin_v1_bytes = b"FINANCE_LEDGER_Q4_V1_CONFIDENTIAL";
    let fin_v1 = h
        .encrypt_doc(
            &alice,
            ws_fin,
            "/Finance/ledger_q4.txt",
            "t4_1_fin_v1.txt",
            fin_v1_bytes,
        )
        .await
        .unwrap()
        .json();
    let fin_v1_res = fin_v1["resource_id"].as_str().unwrap().to_owned();

    h.encrypt_doc(
        &alice,
        ws_eng,
        "/Eng/design_doc.txt",
        "t4_1_eng_v1.txt",
        b"ENG_DESIGN_V1",
    )
    .await
    .unwrap();
    h.encrypt_doc(
        &alice,
        ws_pers,
        "/Personal/notes.txt",
        "t4_1_pers_v1.txt",
        b"ALICE_PERSONAL_V1",
    )
    .await
    .unwrap();

    // Incident: Bob's travel laptop `dev_bob_lost` is stolen -> Bob revokes it from `dev_bob_work` (text mode).
    let revoke_text = h
        .revoke_device_cli(&bob, "dev_bob_lost", false)
        .await
        .unwrap();
    assert!(
        revoke_text.stdout.contains(&format!(
            "veil workspace rotate-wkek --workspace-id {ws_fin}"
        )),
        "revoke text must print rotate-wkek for Finance:\n{}",
        revoke_text.stdout
    );
    assert!(
        revoke_text.stdout.contains(&format!(
            "veil workspace rotate-wkek --workspace-id {ws_eng}"
        )),
        "revoke text must print rotate-wkek for Engineering:\n{}",
        revoke_text.stdout
    );
    assert!(
        !revoke_text.stdout.contains(ws_pers),
        "revoke text must NOT include Alice's Personal workspace:\n{}",
        revoke_text.stdout
    );

    // Alice audits all 3 workspaces via `veil --json workspace status`.
    let fin_st = h
        .workspace_status(&alice, ws_fin, true)
        .await
        .unwrap()
        .json();
    let eng_st = h
        .workspace_status(&alice, ws_eng, true)
        .await
        .unwrap()
        .json();
    let pers_st = h
        .workspace_status(&alice, ws_pers, true)
        .await
        .unwrap()
        .json();
    assert_eq!(fin_st["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_STALE));
    assert_eq!(
        fin_st["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert_eq!(eng_st["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_STALE));
    assert_eq!(
        eng_st["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert_eq!(
        pers_st["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );

    // While stale: Carol reads existing Finance doc; Bob's Finance upload is blocked (409); Personal accepts uploads.
    let carol_stale_read = h
        .open_doc_inspect(&carol, ws_fin, &fin_v1_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        carol_stale_read["plaintext_sha256"],
        json!(sha256_hex(fin_v1_bytes))
    );

    let bob_blocked = h
        .encrypt_doc(
            &bob,
            ws_fin,
            "/Finance/blocked.txt",
            "t4_1_fin_blocked.txt",
            b"BLOCKED_FINANCE_UPLOAD",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            bob_blocked,
            CliError::Server {
                status: 409,
                ref code,
                ..
            } if code == "WKEK_EPOCH_STALE"
        ),
        "Bob's Finance upload while stale must fail with 409 WKEK_EPOCH_STALE, got: {bob_blocked:?}"
    );

    h.encrypt_doc(
        &alice,
        ws_pers,
        "/Personal/notes2.txt",
        "t4_1_pers_v2.txt",
        b"PERSONAL_STILL_ACTIVE",
    )
    .await
    .unwrap();

    // Alice executes recovery rotate-wkek for both Finance & Engineering.
    for ws in [ws_fin, ws_eng] {
        let rot = h
            .rotate_wkek_cli(&alice, ws, false, true)
            .await
            .unwrap()
            .json();
        assert_eq!(rot["new_wk_version"], json!(2));
        assert_eq!(rot["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
        let st = h.workspace_status(&alice, ws, true).await.unwrap().json();
        assert_eq!(st["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
        assert_eq!(st["wk_version"], json!(2));
    }

    // Bob uploads a new Finance v2 doc from dev_bob_work; Carol reads BOTH historical v1 and new v2 docs.
    let fin_v2_bytes = b"FINANCE_LEDGER_Q1_V2_POST_RECOVERY";
    let fin_v2 = h
        .encrypt_doc(
            &bob,
            ws_fin,
            "/Finance/ledger_q1.txt",
            "t4_1_fin_v2.txt",
            fin_v2_bytes,
        )
        .await
        .unwrap()
        .json();
    let fin_v2_res = fin_v2["resource_id"].as_str().unwrap().to_owned();

    let carol_v1 = h
        .open_doc_inspect(&carol, ws_fin, &fin_v1_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        carol_v1["plaintext_sha256"],
        json!(sha256_hex(fin_v1_bytes))
    );
    let carol_v2 = h
        .open_doc_inspect(&carol, ws_fin, &fin_v2_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        carol_v2["plaintext_sha256"],
        json!(sha256_hex(fin_v2_bytes))
    );

    // Stolen laptop `dev_bob_lost` is permanently locked out of both status & document decryption.
    h.advance_totp_window();
    let mut lost_st_in = ScriptedSecretInput::from_stdin_lines([
        bob_lost_pass.to_owned(),
        h.generate_totp_code(&bob.totp_secret),
    ]);
    let lost_st_err = h
        .run_cli_json(
            &bob_lost_cfg,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_fin,
                "--device-id",
                "dev_bob_lost",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut lost_st_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            lost_st_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "stolen laptop workspace status must fail with 401/403, got: {lost_st_err:?}"
    );

    h.advance_totp_window();
    let mut lost_open_in = ScriptedSecretInput::from_stdin_lines([
        bob_lost_pass.to_owned(),
        h.generate_totp_code(&bob.totp_secret),
    ]);
    let lost_open_err = h
        .run_cli_json(
            &bob_lost_cfg,
            &[
                "open",
                "--workspace-id",
                ws_fin,
                "--resource-id",
                &fin_v2_res,
                "--inspect-only",
                "--device-id",
                "dev_bob_lost",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut lost_open_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            lost_open_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "stolen laptop document open must fail with 401/403, got: {lost_open_err:?}"
    );
}

/// **C-T4.2:** Strict-`PQ` organization migration across hybrid (`v3`) and legacy (`v1`
/// `x25519`) CLI devices: `rotate-wkek --require-pq` blocks fail-closed until Bob revokes his
/// classical device (triggering `stale` + recovery guidance), then succeeds atomically with
/// 100% `PQ`-hybrid envelopes while preserving historical v1 access and locking out legacy.
#[tokio::test]
async fn t4_cli_strict_pq_org_migration_across_hybrid_and_legacy_devices() {
    let h = Story183CliHarness::spawn_with_config(HarnessConfig {
        require_device_pop: false,
        require_pq_hybrid_kem: false,
        enforce_stale_wkek_on_revocation: true,
        max_devices_per_user: 64,
    })
    .await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "t4_2_alice",
            "t4_2_alice@veil.test",
            "AliceT42Pass!2026",
            "dev_t4_2_alice_pq",
            "AliceT42Key!2026",
        )
        .await;
    // Bob starts with a legacy classical x25519 v1 device, then enrolls a new PQ v3 device.
    let bob_legacy = h
        .enroll_user_with_mode(
            "t4_2_bob_legacy",
            "t4_2_bob@veil.test",
            "BobT42Pass!2026",
            "dev_bob_legacy",
            "BobT42Legacy!2026",
            true,
        )
        .await;
    let bob_pq_pass = "BobT42Pq!2026";
    let bob_pq_cfg = h
        .enroll_extra_device(&bob_legacy, "t4_2_bob_pq", "dev_bob_pq", bob_pq_pass, false)
        .await;
    let bob_pq = EnrolledUser {
        user_id: bob_legacy.user_id.clone(),
        email: bob_legacy.email.clone(),
        password: bob_legacy.password.clone(),
        device_id: "dev_bob_pq".to_owned(),
        totp_secret: bob_legacy.totp_secret.clone(),
        passphrase: bob_pq_pass.to_owned(),
        config_dir: bob_pq_cfg,
    };

    let ws_id = h
        .create_and_sync_workspace(&mut admin, &alice, "PQ Migration Vault", None)
        .await;
    h.add_member(&alice, &ws_id, &bob_legacy, "editor")
        .await
        .unwrap();

    let hist_v1_bytes = b"HISTORICAL_V1_DOC_PRE_PQ_MIGRATION";
    let hist_v1 = h
        .encrypt_doc(
            &alice,
            &ws_id,
            "/Migration/historical_v1.txt",
            "t4_2_v1.txt",
            hist_v1_bytes,
        )
        .await
        .unwrap()
        .json();
    let hist_v1_res = hist_v1["resource_id"].as_str().unwrap().to_owned();

    // 1. Alice attempts `rotate-wkek --require-pq` -> blocked fail-closed by Bob's classical device.
    let blocked_pq = h
        .rotate_wkek_cli(&alice, &ws_id, true, true)
        .await
        .unwrap_err();
    assert!(
        matches!(blocked_pq, CliError::CapabilityDenied(_))
            || matches!(
                blocked_pq,
                CliError::Server {
                    status: 409,
                    ref code,
                    ..
                } if code == "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"
            ),
        "strict-PQ rotation must fail closed while legacy device is active, got: {blocked_pq:?}"
    );
    assert_eq!(
        h.workspace_status(&alice, &ws_id, true)
            .await
            .unwrap()
            .json()["wk_version"],
        json!(1)
    );

    // 2. Bob revokes his legacy classical device from his PQ v3 device (text mode).
    let rev_text = h
        .revoke_device_cli(&bob_pq, "dev_bob_legacy", false)
        .await
        .unwrap();
    assert!(
        rev_text.stdout.contains(&format!(
            "veil workspace rotate-wkek --workspace-id {ws_id}"
        )),
        "legacy device revoke must output rotate-wkek guidance:\n{}",
        rev_text.stdout
    );

    // 3. Alice confirms stale posture via `workspace status`, then runs `rotate-wkek --require-pq`.
    let st_stale = h
        .workspace_status(&alice, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st_stale["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_STALE)
    );
    assert_eq!(
        st_stale["wkek_stale_reason"],
        json!(WKEK_STALE_REASON_DEVICE_REVOKED)
    );
    assert_eq!(st_stale["wk_version"], json!(1));

    let rot_pq = h
        .rotate_wkek_cli(&alice, &ws_id, true, true)
        .await
        .unwrap()
        .json();
    assert_eq!(rot_pq["previous_wk_version"], json!(1));
    assert_eq!(rot_pq["new_wk_version"], json!(2));
    assert_eq!(rot_pq["wkek_epoch_status"], json!(WKEK_EPOCH_STATUS_ACTIVE));
    assert_eq!(rot_pq["wrapped_devices"], json!(2));

    let st_active = h
        .workspace_status(&alice, &ws_id, true)
        .await
        .unwrap()
        .json();
    assert_eq!(
        st_active["wkek_epoch_status"],
        json!(WKEK_EPOCH_STATUS_ACTIVE)
    );
    assert_eq!(st_active["wk_version"], json!(2));
    assert_eq!(st_active["all_active_envelopes_pq_hybrid"], json!(true));

    // 4. Bob's PQ v3 device reads the historical v1 doc and uploads a new v2 doc; Alice reads v2 doc.
    let bob_reads_v1 = h
        .open_doc_inspect(&bob_pq, &ws_id, &hist_v1_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        bob_reads_v1["plaintext_sha256"],
        json!(sha256_hex(hist_v1_bytes))
    );

    let post_pq_v2_bytes = b"POST_STRICT_PQ_MIGRATION_V2_DOCUMENT";
    let post_pq_v2 = h
        .encrypt_doc(
            &bob_pq,
            &ws_id,
            "/Migration/post_pq_v2.txt",
            "t4_2_v2.txt",
            post_pq_v2_bytes,
        )
        .await
        .unwrap()
        .json();
    let post_pq_v2_res = post_pq_v2["resource_id"].as_str().unwrap().to_owned();

    let alice_reads_v2 = h
        .open_doc_inspect(&alice, &ws_id, &post_pq_v2_res)
        .await
        .unwrap()
        .json();
    assert_eq!(
        alice_reads_v2["plaintext_sha256"],
        json!(sha256_hex(post_pq_v2_bytes))
    );

    // 5. Legacy classical device is permanently locked out of both status and open.
    let legacy_status_err = h
        .workspace_status(&bob_legacy, &ws_id, true)
        .await
        .unwrap_err();
    assert!(
        matches!(
            legacy_status_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "revoked legacy device must be locked out of workspace status, got: {legacy_status_err:?}"
    );
    let legacy_open_err = h
        .open_doc_inspect(&bob_legacy, &ws_id, &post_pq_v2_res)
        .await
        .unwrap_err();
    assert!(
        matches!(
            legacy_open_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "revoked legacy device must be locked out of open, got: {legacy_open_err:?}"
    );
}
