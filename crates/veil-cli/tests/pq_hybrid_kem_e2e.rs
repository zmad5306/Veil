//! End-to-end multi-user CLI integration tests for Milestone 6 Story #115:
//! Post-Quantum Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) device keystore v2,
//! default hybrid enrollment, automatic no-downgrade hybrid wrapping, mixed legacy v1 + PQ v2
//! interoperability, 1-step workspace PQ upgrade via `rotate-wkek`, client `--require-pq` and
//! server `VEIL_REQUIRE_PQ_HYBRID_KEM=true` fail-closed enforcement, and 1-byte `kem_ciphertext`
//! tamper rejection.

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

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::envelope_codec::{
    find_active_device_envelope, unwrap_file_dek_from_server, unwrap_workspace_key_from_server,
};
use veil_cli::{
    Cli, CliClock, CliError, EncryptedDeviceKeystore, KEYSTORE_FORMAT_VERSION_V1,
    KEYSTORE_FORMAT_VERSION_V3, ScriptedSecretInput, SecretText, SessionStore,
    WORKSPACE_MANIFEST_RESOURCE_ID, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    ClientKeyPair, CryptoError, KdfParams, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN,
    MemoryLockPolicy, PurgeRegistry,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, DeviceKeyStatus,
    DevicePublicKeyAlgorithm, DevicePublicKeyRecord, DeviceTrustPosture, HardwareIsolationPosture,
    InMemoryAuditStore, InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore,
    KeyVaultStore as _, STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, TestClock,
    build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-m6-pq-cli-e2e-bootstrap-2026";

#[derive(Debug)]
struct CmdOutput {
    stdout: String,
    stderr: String,
}

impl CmdOutput {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|err| {
            panic!(
                "expected valid JSON stdout, got error {err}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct EnrolledUser {
    user_id: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

struct PqCliHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl PqCliHarness {
    async fn spawn(require_pq_hybrid_kem: bool) -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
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
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 10;
        config.totp_rate_limit_window_secs = 180;
        config.require_pq_hybrid_kem = require_pq_hybrid_kem;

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
            "pq@veil.test".to_owned(),
        );
        let now_u64 = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(now_u64)
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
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
        .await?;

        Ok(CmdOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
            stderr: String::from_utf8(stderr_buf).unwrap(),
        })
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "pq_admin@veil.test",
                "password": "AdminPqPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": "pq_admin@veil.test",
                "password": "AdminPqPassword!2026"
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
            .json(&json!({ "current_password": "AdminPqPassword!2026" }))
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

    async fn enroll_user(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
    ) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cli_{label}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await
            .unwrap()
            .json();
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await
            .unwrap();

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut enroll_in,
            )
            .await
            .unwrap()
            .json();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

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
        let dev_json = self
            .run_cli(&config_dir, &enroll_args, &mut dev_in)
            .await
            .unwrap()
            .json();

        let ks_path = PathBuf::from(dev_json["keystore_path"].as_str().unwrap());
        let ks = EncryptedDeviceKeystore::load(&ks_path).unwrap();
        if classical_only {
            assert_eq!(dev_json["algorithm"], "x25519");
            assert!(dev_json.get("public_key_mlkem768_b64").is_none());
            assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V1);
        } else {
            assert_eq!(dev_json["algorithm"], "x25519-mlkem768");
            let mlkem_b64 = dev_json["public_key_mlkem768_b64"].as_str().unwrap();
            assert_eq!(
                BASE64_STANDARD.decode(mlkem_b64).unwrap().len(),
                ML_KEM_768_PUBLIC_KEY_LEN
            );
            assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);
        }

        EnrolledUser {
            user_id,
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
        }
    }
}

#[tokio::test]
async fn pq_native_team_workspace_wkek_restricted_add_member_and_edit_e2e() {
    let h = PqCliHarness::spawn(false).await;
    let mut admin = h.bootstrap_admin().await;

    // Default enrollment creates v3 Hybrid X25519 + ML-KEM-768 + Ed25519 DPoP devices.
    let user_b = h
        .enroll_user(
            "pq_owner_b",
            "pq_owner_b@veil.test",
            "OwnerBPq!2026",
            "dev_b_pq_01",
            "OwnerBPqKey!2026",
            false,
        )
        .await;
    let user_a = h
        .enroll_user(
            "pq_editor_a",
            "pq_editor_a@veil.test",
            "EditorAPq!2026",
            "dev_a_pq_01",
            "EditorAPqKey!2026",
            false,
        )
        .await;

    // 1. User B creates workspace with `--require-pq` and mounts it.
    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let ws_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "PQ Native Vault",
                "--require-pq",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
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
        .await
        .unwrap();

    // 2. User B uploads BOTH a team-pool (`WKEK -> DEK`) doc and a `--restricted` doc with `--require-pq`.
    let staging = tempfile::tempdir().unwrap();
    let team_file = staging.path().join("roadmap.txt");
    fs::write(&team_file, b"PQ team-pool roadmap v1").unwrap();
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
                &team_file.display().to_string(),
                "--virtual-path",
                "/Team/Roadmap.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_team_in,
        )
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let restricted_file = staging.path().join("board.txt");
    fs::write(&restricted_file, b"PQ restricted board memo v1").unwrap();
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
                &restricted_file.display().to_string(),
                "--virtual-path",
                "/Exec/Board.txt",
                "--restricted",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_res_in,
        )
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. User B onboards User A via O(1) `workspace add-member --require-pq` and shares restricted doc.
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
                &user_a.user_id,
                "--role",
                "editor",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(add_out["shared_envelopes"], 1);

    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let share_out = h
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
        .await
        .unwrap()
        .json();
    assert_eq!(share_out["shared_envelopes"], 1);

    // 4. Inspect EVERY active wrapped_key_envelope in the server vault: ALL MUST be hybrid
    //    `x25519-mlkem768-hkdf-sha256-*` with exact 1,088-byte `kem_ciphertext`.
    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let manifest_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws_id, &manifest_res_id, None, true)
        .await
        .unwrap();
    assert_eq!(manifest_envs.len(), 2);
    for env in &manifest_envs {
        assert!(
            env.wrap_algorithm
                .as_str()
                .starts_with("x25519-mlkem768-hkdf-sha256-"),
            "expected PQ hybrid WKEK envelope, got `{}`",
            env.wrap_algorithm
        );
        assert_eq!(
            env.kem_ciphertext.as_deref().map(<[u8]>::len),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );
    }

    let restricted_envs = h
        .key_vault
        .list_wrapped_envelopes(
            &core_ws_id,
            &ResourceId::new(&restricted_res_id).unwrap(),
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(restricted_envs.len(), 2);
    for env in &restricted_envs {
        assert!(
            env.wrap_algorithm
                .as_str()
                .starts_with("x25519-mlkem768-hkdf-sha256-"),
            "expected PQ hybrid restricted DEK envelope, got `{}`",
            env.wrap_algorithm
        );
        assert_eq!(
            env.kem_ciphertext.as_deref().map(<[u8]>::len),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );
    }

    // 5. User A (Editor) opens and updates the team-pool doc (`WKEK -> DEK`), while Owner B
    //    updates the `--restricted` doc with `--require-pq` and User A opens the rotated PQ doc!
    let out_dir = tempfile::tempdir().unwrap();
    let team_out_path = out_dir.path().join("team_opened.txt");
    h.advance_totp_window();
    let mut open_team_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_a.config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &team_res_id,
                "--output",
                &team_out_path.display().to_string(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_team_in,
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read(&team_out_path).unwrap(),
        b"PQ team-pool roadmap v1"
    );

    let updated_team = staging.path().join("roadmap_v2.txt");
    fs::write(&updated_team, b"PQ team-pool roadmap v2 by User A").unwrap();
    h.advance_totp_window();
    let mut team_update_input = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_a.config_dir,
            &[
                "update",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &team_res_id,
                "--input",
                &updated_team.display().to_string(),
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut team_update_input,
        )
        .await
        .unwrap();

    let updated_restricted = staging.path().join("board_v2.txt");
    fs::write(
        &updated_restricted,
        b"PQ restricted board memo v2 by Owner B",
    )
    .unwrap();
    h.advance_totp_window();
    let mut upd_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_b.config_dir,
            &[
                "update",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_res_id,
                "--input",
                &updated_restricted.display().to_string(),
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upd_in,
        )
        .await
        .unwrap();

    // Verify rotated restricted envelopes (key_version 2) for BOTH User A and User B remain hybrid PQ!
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
                .starts_with("x25519-mlkem768-hkdf-sha256-")
        );
        assert_eq!(
            env.kem_ciphertext.as_deref().map(<[u8]>::len),
            Some(ML_KEM_768_CIPHERTEXT_LEN)
        );
    }

    // User A opens Owner B's PQ-rotated restricted update seamlessly.
    let a_verify_path = out_dir.path().join("board_v2_verified.txt");
    h.advance_totp_window();
    let mut open_a_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_a.config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &restricted_res_id,
                "--output",
                &a_verify_path.display().to_string(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_a_in,
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read(&a_verify_path).unwrap(),
        b"PQ restricted board memo v2 by Owner B"
    );
}

#[tokio::test]
async fn mixed_fleet_legacy_v1_pq_v2_interop_and_one_step_rotate_wkek_upgrade() {
    let h = PqCliHarness::spawn(false).await;
    let mut admin = h.bootstrap_admin().await;

    // 1. User B starts with a legacy classical v1 device (`--classical-only`).
    let user_b = h
        .enroll_user(
            "legacy_b",
            "legacy_owner_b@veil.test",
            "LegacyOwner!2026",
            "dev_b_classic_v1",
            "LegacyPass!2026",
            true,
        )
        .await;

    // Legacy v1 device creates workspace -> WKEK(v1) is classically wrapped.
    h.advance_totp_window();
    let mut create_in =
        ScriptedSecretInput::from_stdin_lines([h.generate_totp_code(&user_b.totp_secret)]);
    let ws_id = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Pre-PQ Legacy Vault",
                "--totp-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &user_b.user_id, "owner")
        .await;

    h.advance_totp_window();
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([h.generate_totp_code(&user_b.totp_secret)]);
    let _ = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
            ],
            &mut mount_in,
        )
        .await
        .unwrap();

    // Confirm WKEK(v1) envelope for legacy device is classical `x25519-hkdf-sha256-*`.
    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap();
    let v1_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws_id, &manifest_res_id, None, true)
        .await
        .unwrap();
    assert_eq!(v1_envs.len(), 1);
    assert_eq!(
        v1_envs[0].wrap_algorithm.as_str(),
        "x25519-hkdf-sha256-aes-256-gcm"
    );
    assert!(v1_envs[0].kem_ciphertext.is_none());

    // Round-1 [H-3]: `POST /v1/workspaces/{ws}/resources/{res}/commitment` unconditionally requires
    // an active Ed25519 DPoP device proof, so a legacy v1 device without Ed25519 DPoP fails closed
    // with `401 DPOP_PROOF_MISSING` when committing the workspace manifest.
    let staging = tempfile::tempdir().unwrap();
    let pre_pq_file = staging.path().join("historical.txt");
    fs::write(
        &pre_pq_file,
        b"Historical document created before PQ upgrade",
    )
    .unwrap();
    h.advance_totp_window();
    let mut legacy_up_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let legacy_up_err = h
        .run_cli(
            &user_b.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &pre_pq_file.display().to_string(),
                "--virtual-path",
                "/Archive/LegacyBlocked.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut legacy_up_in,
        )
        .await
        .expect_err(
            "H-3: v1 non-DPoP manifest commit must fail closed with 401 DPOP_PROOF_MISSING",
        );
    assert_eq!(legacy_up_err.http_status(), Some(401));
    assert_eq!(legacy_up_err.server_code(), Some("DPOP_PROOF_MISSING"));

    // 2. User B enrolls a new v3 PQ hybrid+DPoP device (`dev_b_pq_v2`) in its own config_dir/session
    //    so legacy v1 `dev_b_classic_v1` keeps its own unbound mixed-fleet session!
    let pq_config_dir = h.work_dir.path().join("cfg_legacy_b_pq_v3");
    fs::create_dir_all(&pq_config_dir).unwrap();
    let pq_passphrase = "PqDevicePass!2026";
    h.advance_totp_window();
    let mut login_pq_in = ScriptedSecretInput::from_stdin_lines([
        "LegacyOwner!2026".to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &pq_config_dir,
            &[
                "login",
                "--email",
                "legacy_owner_b@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_pq_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut enroll_pq_in = ScriptedSecretInput::from_stdin_lines([
        pq_passphrase.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let enroll_pq_json = h
        .run_cli(
            &pq_config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_b_pq_v2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enroll_pq_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(enroll_pq_json["algorithm"], "x25519-mlkem768");

    // 3. Legacy v1 device runs `workspace add-device` for `dev_b_pq_v2` -> even though the caller
    //    is a v1 classical device, `dev_b_pq_v2` MUST automatically receive a PQ HYBRID envelope!
    h.advance_totp_window();
    let mut add_dev_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &user_b.config_dir,
            &[
                "workspace",
                "add-device",
                "--workspace-id",
                &ws_id,
                "--device-id",
                &user_b.device_id,
                "--target-device-id",
                "dev_b_pq_v2",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_dev_in,
        )
        .await
        .unwrap();

    let mixed_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws_id, &manifest_res_id, None, true)
        .await
        .unwrap();
    assert_eq!(mixed_envs.len(), 2);
    let pq_v1_env = mixed_envs
        .iter()
        .find(|e| e.recipient_device_id.as_str() == "dev_b_pq_v2")
        .expect("PQ device must have active WKEK v1 envelope");
    assert_eq!(
        pq_v1_env.wrap_algorithm.as_str(),
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm"
    );
    assert_eq!(
        pq_v1_env.kem_ciphertext.as_deref().map(<[u8]>::len),
        Some(ML_KEM_768_CIPHERTEXT_LEN)
    );

    // Mount workspace on `dev_b_pq_v2` and upload the historical pre-upgrade document under WKEK(v1)!
    h.advance_totp_window();
    let mut pq_mount_in = ScriptedSecretInput::from_stdin_lines([
        pq_passphrase.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &pq_config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut pq_mount_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut up_in = ScriptedSecretInput::from_stdin_lines([
        pq_passphrase.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let pre_pq_res_id = h
        .run_cli(
            &pq_config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &pre_pq_file.display().to_string(),
                "--virtual-path",
                "/Archive/Historical.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_in,
        )
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Revoke legacy classical device and run 1-step `workspace rotate-wkek --require-pq` from `dev_b_pq_v2`.
    h.advance_totp_window();
    let mut revoke_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        pq_passphrase.to_owned(),
    ]);
    let _ = h
        .run_cli(
            &pq_config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                &user_b.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut revoke_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([
        pq_passphrase.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let rot_json = h
        .run_cli(
            &pq_config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--device-id",
                "dev_b_pq_v2",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["new_wk_version"], 2);

    // 5. Verify WKEK(v2) is strictly PQ-hybrid-wrapped (0 classical envelopes active) AND `dev_b_pq_v2`
    //    still reads the historical pre-PQ document via the `WKEK v2 -> v1` chain with ZERO blob re-encryption!
    let v2_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws_id, &manifest_res_id, None, true)
        .await
        .unwrap();
    assert_eq!(v2_envs.len(), 1);
    assert_eq!(v2_envs[0].recipient_device_id.as_str(), "dev_b_pq_v2");
    assert_eq!(v2_envs[0].key_version, 2);
    assert_eq!(
        v2_envs[0].wrap_algorithm.as_str(),
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm"
    );
    assert_eq!(
        v2_envs[0].kem_ciphertext.as_deref().map(<[u8]>::len),
        Some(ML_KEM_768_CIPHERTEXT_LEN)
    );

    let out_dir = tempfile::tempdir().unwrap();
    let recovered_path = out_dir.path().join("historical_recovered.txt");
    h.advance_totp_window();
    let mut open_in = ScriptedSecretInput::from_stdin_lines([
        pq_passphrase.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &pq_config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &pre_pq_res_id,
                "--device-id",
                "dev_b_pq_v2",
                "--output",
                &recovered_path.display().to_string(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read(&recovered_path).unwrap(),
        b"Historical document created before PQ upgrade"
    );
}

#[tokio::test]
async fn fail_closed_require_pq_server_policy_and_kem_ciphertext_tamper_rejection() {
    // Part A: Client `--require-pq` rejects classical devices fail-closed across workspace & doc commands.
    let h = PqCliHarness::spawn(false).await;
    let mut admin = h.bootstrap_admin().await;

    let pq_owner = h
        .enroll_user(
            "pq_owner",
            "pq_policy_owner@veil.test",
            "PqPolicyOwner!2026",
            "dev_policy_pq",
            "PqPolicyKey!2026",
            false,
        )
        .await;
    let classic_user = h
        .enroll_user(
            "classic_user",
            "classic_policy@veil.test",
            "ClassicPolicy!2026",
            "dev_policy_classic",
            "ClassicPolicyKey!2026",
            true,
        )
        .await;

    // Classical user attempting `workspace create --require-pq` MUST fail closed.
    h.advance_totp_window();
    let mut classic_ws_in =
        ScriptedSecretInput::from_stdin_lines([h.generate_totp_code(&classic_user.totp_secret)]);
    let classic_ws_err = h
        .run_cli(
            &classic_user.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Blocked Classical PQ WS",
                "--require-pq",
                "--totp-stdin",
            ],
            &mut classic_ws_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(classic_ws_err, CliError::CapabilityDenied(_)));

    // PQ owner creates workspace & mounts.
    h.advance_totp_window();
    let mut pq_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&pq_owner.totp_secret),
        pq_owner.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &pq_owner.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Strict PQ Workspace",
                "--require-pq",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut pq_ws_in,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &pq_owner.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&pq_owner.totp_secret),
        pq_owner.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &pq_owner.config_dir,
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
        .await
        .unwrap();

    // PQ owner attempting `workspace add-member --require-pq` for classical-only user MUST fail closed!
    h.advance_totp_window();
    let mut add_classic_in = ScriptedSecretInput::from_stdin_lines([
        pq_owner.passphrase.clone(),
        h.generate_totp_code(&pq_owner.totp_secret),
    ]);
    let add_classic_err = h
        .run_cli(
            &pq_owner.config_dir,
            &[
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &classic_user.user_id,
                "--role",
                "editor",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_classic_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(add_classic_err, CliError::CapabilityDenied(_)));

    // Grant classical user membership without --require-pq, then verify `--restricted --require-pq`
    // and `rotate-wkek --require-pq` BOTH reject the classical recipient fail-closed!
    h.assign_role(&mut admin, &ws_id, &classic_user.user_id, "editor")
        .await;
    let staging = tempfile::tempdir().unwrap();
    let secret_file = staging.path().join("strict.txt");
    fs::write(&secret_file, b"strict PQ restricted payload").unwrap();
    h.advance_totp_window();
    let mut up_classic_rec_in = ScriptedSecretInput::from_stdin_lines([
        pq_owner.passphrase.clone(),
        h.generate_totp_code(&pq_owner.totp_secret),
    ]);
    let up_err = h
        .run_cli(
            &pq_owner.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &secret_file.display().to_string(),
                "--virtual-path",
                "/Strict/Doc.txt",
                "--restricted",
                "--require-pq",
                "--recipient-user",
                &classic_user.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up_classic_rec_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(up_err, CliError::CapabilityDenied(_)));

    h.advance_totp_window();
    let mut rot_classic_in = ScriptedSecretInput::from_stdin_lines([
        pq_owner.passphrase.clone(),
        h.generate_totp_code(&pq_owner.totp_secret),
    ]);
    let rot_err = h
        .run_cli(
            &pq_owner.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_classic_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(rot_err, CliError::CapabilityDenied(_)));

    // Part B: 1-byte `kem_ciphertext` tamper MUST fail closed with `AuthenticationFailed`,
    //         and a legacy v1 keystore MUST fail closed on a hybrid envelope.
    let store = SessionStore::new(pq_owner.config_dir.clone());
    let pq_keystore = EncryptedDeviceKeystore::load(
        &store.device_keystore_path(&DeviceId::new(&pq_owner.device_id).unwrap()),
    )
    .unwrap();
    let registry = PurgeRegistry::new();
    let pq_keypair = pq_keystore
        .unlock(&SecretText::new(&pq_owner.passphrase), &registry)
        .unwrap();

    let classic_store = SessionStore::new(classic_user.config_dir.clone());
    let classic_keystore = EncryptedDeviceKeystore::load(
        &classic_store.device_keystore_path(&DeviceId::new(&classic_user.device_id).unwrap()),
    )
    .unwrap();
    let classic_keypair = classic_keystore
        .unlock(&SecretText::new(&classic_user.passphrase), &registry)
        .unwrap();

    let pq_device_id = DeviceId::new(&pq_owner.device_id).unwrap();
    let pq_keypair_handle = registry.register_secret(pq_keypair);

    // Retrieve the live server WKEK envelope via VeilApiClient and tamper 1 byte of kem_ciphertext_b64.
    let mut owner_session = store.load_for_server(&h.server_url).unwrap();
    let api = veil_cli::VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(pq_device_id.clone(), pq_keypair_handle.clone());
    let retrieved = veil_cli::ephemeral_retrieve_verified(
        &api,
        &store,
        &owner_session,
        None,
        &WorkspaceId::new(&ws_id).unwrap(),
        &ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).unwrap(),
        &pq_device_id,
        None,
        h.clock.now(),
    )
    .await
    .unwrap();
    owner_session.purge();

    let live_env = find_active_device_envelope(
        &retrieved.envelopes,
        &pq_owner.device_id,
        retrieved.current_key_version,
    )
    .unwrap();
    assert!(live_env.wrap_algorithm.starts_with("x25519-mlkem768-"));

    // Untampered unwrap succeeds.
    assert!(
        pq_keypair_handle
            .with_lock(|kp| unwrap_workspace_key_from_server(
                live_env,
                kp,
                &ws_id,
                &pq_owner.device_id,
                retrieved.current_key_version,
                MemoryLockPolicy::NoLock,
            ))
            .is_ok()
    );

    // Classical v1 keystore fails closed on hybrid envelope.
    assert!(matches!(
        unwrap_workspace_key_from_server(
            live_env,
            &classic_keypair,
            &ws_id,
            &pq_owner.device_id,
            retrieved.current_key_version,
            MemoryLockPolicy::NoLock,
        ),
        Err(CliError::CapabilityDenied(_))
    ));

    // Flipping 1 byte in `kem_ciphertext_b64` MUST fail closed (`AuthenticationFailed`).
    let mut tampered = live_env.clone();
    let mut kem_bytes = BASE64_STANDARD
        .decode(tampered.kem_ciphertext_b64.as_deref().unwrap())
        .unwrap();
    assert_eq!(kem_bytes.len(), ML_KEM_768_CIPHERTEXT_LEN);
    kem_bytes[0] ^= 0x80;
    tampered.kem_ciphertext_b64 = Some(BASE64_STANDARD.encode(&kem_bytes));
    assert!(matches!(
        pq_keypair_handle.with_lock(|kp| unwrap_workspace_key_from_server(
            &tampered,
            kp,
            &ws_id,
            &pq_owner.device_id,
            retrieved.current_key_version,
            MemoryLockPolicy::NoLock,
        )),
        Err(CliError::Crypto(CryptoError::AuthenticationFailed))
    ));
    // Also verify tampered hybrid file envelope fails closed when unwrapped via unwrap_file_dek_from_server.
    assert!(matches!(
        pq_keypair_handle.with_lock(|kp| unwrap_file_dek_from_server(
            &tampered,
            kp,
            &ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            &pq_owner.device_id,
            retrieved.current_key_version,
            MemoryLockPolicy::NoLock,
        )),
        Err(CliError::Crypto(CryptoError::AuthenticationFailed))
    ));

    // Part C: Server `VEIL_REQUIRE_PQ_HYBRID_KEM=true` rejects `--classical-only` device enrollment
    //         fail-closed with HTTP 400 `PQ_HYBRID_KEM_REQUIRED`, while default hybrid enroll succeeds.
    let strict_srv = PqCliHarness::spawn(true).await;
    let config_dir = strict_srv.work_dir.path().join("strict_srv_user");
    fs::create_dir_all(&config_dir).unwrap();

    let mut reg_in = ScriptedSecretInput::from_stdin_lines(["StrictSrvPw!2026"]);
    let _ = strict_srv
        .run_cli(
            &config_dir,
            &[
                "register",
                "--email",
                "strict_srv@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();
    let mut login_in = ScriptedSecretInput::from_stdin_lines(["StrictSrvPw!2026"]);
    let _ = strict_srv
        .run_cli(
            &config_dir,
            &[
                "login",
                "--email",
                "strict_srv@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();
    let mut enroll_in = ScriptedSecretInput::from_stdin_lines(["StrictSrvPw!2026"]);
    let totp_secret = strict_srv
        .run_cli(
            &config_dir,
            &["totp", "enroll", "--password-stdin"],
            &mut enroll_in,
        )
        .await
        .unwrap()
        .json()["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut confirm_in =
        ScriptedSecretInput::from_stdin_lines([strict_srv.generate_totp_code(&totp_secret)]);
    let _ = strict_srv
        .run_cli(
            &config_dir,
            &["totp", "confirm", "--code-stdin"],
            &mut confirm_in,
        )
        .await
        .unwrap();

    // `--classical-only` MUST be rejected with HTTP 400 `PQ_HYBRID_KEM_REQUIRED`!
    strict_srv.advance_totp_window();
    let mut classic_enroll_in = ScriptedSecretInput::from_stdin_lines([
        "ClassicRejected!2026".to_owned(),
        strict_srv.generate_totp_code(&totp_secret),
    ]);
    let classic_enroll_err = strict_srv
        .run_cli(
            &config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_rejected_classic",
                "--classical-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut classic_enroll_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        classic_enroll_err,
        CliError::Server {
            status: 400,
            ref code,
            ..
        } if code == "PQ_HYBRID_KEM_REQUIRED"
    ));

    // Default hybrid enrollment MUST succeed on the strict PQ server!
    strict_srv.advance_totp_window();
    let mut hybrid_enroll_in = ScriptedSecretInput::from_stdin_lines([
        "HybridAccepted!2026".to_owned(),
        strict_srv.generate_totp_code(&totp_secret),
    ]);
    let hybrid_enroll_json = strict_srv
        .run_cli(
            &config_dir,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_accepted_pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut hybrid_enroll_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(hybrid_enroll_json["algorithm"], "x25519-mlkem768");
}

#[tokio::test]
async fn cli_pins_local_keystore_and_verifies_enroll_response_fail_closed() {
    use std::sync::atomic::{AtomicU8, Ordering};

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, header};
    use axum::middleware::{self, Next};
    use axum::response::Response;
    use veil_crypto::{ClientKeyPair, HybridClientKeyPair};

    const ATTACK_NONE: u8 = 0;
    const ATTACK_DOWNGRADE_LIST_DEVICES: u8 = 1;
    const ATTACK_SUBSTITUTE_X25519_LIST_DEVICES: u8 = 2;
    const ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES: u8 = 3;
    const ATTACK_DOWNGRADE_ENROLL: u8 = 4;
    const ATTACK_OMIT_CALLER_DEVICE: u8 = 5;
    const ATTACK_REVOKE_CALLER_DEVICE: u8 = 6;

    let attack_mode = Arc::new(AtomicU8::new(ATTACK_NONE));
    let attacker_x25519_b64 = BASE64_STANDARD.encode(
        ClientKeyPair::generate(MemoryLockPolicy::NoLock)
            .unwrap()
            .public_key()
            .as_bytes(),
    );
    let attacker_mlkem_b64 = BASE64_STANDARD.encode(
        HybridClientKeyPair::generate(MemoryLockPolicy::NoLock)
            .unwrap()
            .public_key()
            .ml_kem_768
            .as_bytes(),
    );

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
                if active_mode == ATTACK_NONE || !resp.status().is_success() {
                    return resp;
                }
                let should_intercept = (method == Method::GET
                    && path == "/v1/devices"
                    && matches!(
                        active_mode,
                        ATTACK_DOWNGRADE_LIST_DEVICES
                            | ATTACK_SUBSTITUTE_X25519_LIST_DEVICES
                            | ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES
                            | ATTACK_OMIT_CALLER_DEVICE
                            | ATTACK_REVOKE_CALLER_DEVICE
                    ))
                    || (method == Method::POST
                        && path == "/v1/devices/enroll"
                        && active_mode == ATTACK_DOWNGRADE_ENROLL);
                if !should_intercept {
                    return resp;
                }
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let mut body: Value = serde_json::from_slice(&bytes).unwrap();
                if path == "/v1/devices" {
                    if let Some(devices) = body["devices"].as_array_mut() {
                        if active_mode == ATTACK_OMIT_CALLER_DEVICE {
                            devices.retain(|dev| dev["device_id"] != "dev_alice_pin_v2");
                        } else {
                            for dev in devices {
                                if dev["device_id"] == "dev_alice_pin_v2" {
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
                } else if path == "/v1/devices/enroll" {
                    body["algorithm"] = json!("x25519");
                    body["public_key_mlkem768_b64"] = Value::Null;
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

    let h = PqCliHarness {
        server_url: format!("http://{addr}"),
        clock,
        key_vault,
        http: Client::new(),
        sync_root: tempfile::tempdir().unwrap(),
        work_dir: tempfile::tempdir().unwrap(),
        _server_handle: server_handle,
    };

    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .enroll_user(
            "alice_pin",
            "alice_pin@veil.test",
            "AlicePinPw!2026",
            "dev_alice_pin_v2",
            "AlicePinKs!2026",
            false,
        )
        .await;

    // Enroll a second active PQ device for Alice on a fresh unbound session (ADR-005 §3.1.5)
    // so omitting/revoking `dev_alice_pin_v2` in `GET /v1/devices` still leaves another active
    // device returned by the malicious server.
    let second_dev_config = h.work_dir.path().join("cfg_alice_pin_second");
    h.advance_totp_window();
    let mut second_login_in = ScriptedSecretInput::from_stdin_lines([
        "AlicePinPw!2026".to_owned(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &second_dev_config,
            &[
                "login",
                "--email",
                "alice_pin@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut second_login_in,
        )
        .await
        .unwrap();
    h.advance_totp_window();
    let mut second_dev_in = ScriptedSecretInput::from_stdin_lines([
        "AlicePinSecondKs!2026".to_owned(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &second_dev_config,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_alice_pin_v2_second",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut second_dev_in,
        )
        .await
        .unwrap();

    // Create a legitimate workspace using `dev_alice_pin_v2` while server is honest so
    // add-device, rotate-wkek, and encrypt can be tested under malicious server responses.
    h.advance_totp_window();
    let mut ws_create_input = ScriptedSecretInput::from_stdin_lines([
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
                "Pinned Vault",
                "--device-id",
                "dev_alice_pin_v2",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_create_input,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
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
                "--device-id",
                "dev_alice_pin_v2",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await
        .unwrap();

    // --- Item #2 (PR #121): Down-level server response to `veil device enroll` fails closed & writes ZERO keystore file ---
    // Log in on a fresh unbound session (ADR-005 §3.1.5) before enabling the downgrade attack.
    let bad_enroll_config = h.work_dir.path().join("cfg_alice_pin_downgrade");
    h.advance_totp_window();
    let mut bad_login_in = ScriptedSecretInput::from_stdin_lines([
        "AlicePinPw!2026".to_owned(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &bad_enroll_config,
            &[
                "login",
                "--email",
                "alice_pin@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut bad_login_in,
        )
        .await
        .unwrap();
    attack_mode.store(ATTACK_DOWNGRADE_ENROLL, Ordering::SeqCst);
    h.advance_totp_window();
    let mut bad_enroll_in = ScriptedSecretInput::from_stdin_lines([
        "DowngradedEnroll!2026".to_owned(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let enroll_err = h
        .run_cli(
            &bad_enroll_config,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_downgraded_never_saved",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bad_enroll_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(enroll_err, CliError::CapabilityDenied(_)),
        "expected CapabilityDenied on downgraded enroll response, got {enroll_err:?}"
    );
    let bad_enroll_store = SessionStore::new(bad_enroll_config);
    assert!(
        !bad_enroll_store
            .device_keystore_path(&DeviceId::new("dev_downgraded_never_saved").unwrap())
            .exists(),
        "mismatched/downgraded enroll MUST write zero local keystore file"
    );

    // --- Malicious server downgrading, substituting, omitting, or marking caller's v2 PQ device
    //     non-active MUST fail closed across ALL CLI wrapping paths with ZERO committed envelopes ---
    let staging = tempfile::tempdir().unwrap();
    let secret_file = staging.path().join("restricted.txt");
    fs::write(&secret_file, b"Top secret pinned doc").unwrap();
    let core_ws_id = WorkspaceId::new(&ws_id).unwrap();

    for mode in [
        ATTACK_DOWNGRADE_LIST_DEVICES,
        ATTACK_SUBSTITUTE_X25519_LIST_DEVICES,
        ATTACK_SUBSTITUTE_MLKEM_LIST_DEVICES,
        ATTACK_OMIT_CALLER_DEVICE,
        ATTACK_REVOKE_CALLER_DEVICE,
    ] {
        attack_mode.store(mode, Ordering::SeqCst);

        // 1a. `workspace create`
        h.advance_totp_window();
        let mut create_in = ScriptedSecretInput::from_stdin_lines([
            h.generate_totp_code(&alice.totp_secret),
            alice.passphrase.clone(),
        ]);
        let create_err = h
            .run_cli(
                &alice.config_dir,
                &[
                    "workspace",
                    "create",
                    "--name",
                    "Should Fail Closed",
                    "--device-id",
                    "dev_alice_pin_v2",
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut create_in,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(create_err, CliError::CapabilityDenied(_)),
            "mode {mode}: workspace create must fail closed, got {create_err:?}"
        );

        // 1b. `workspace add-device`
        h.advance_totp_window();
        let mut add_dev_in = ScriptedSecretInput::from_stdin_lines([
            alice.passphrase.clone(),
            h.generate_totp_code(&alice.totp_secret),
        ]);
        let add_dev_err = h
            .run_cli(
                &alice.config_dir,
                &[
                    "workspace",
                    "add-device",
                    "--workspace-id",
                    &ws_id,
                    "--device-id",
                    "dev_alice_pin_v2",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_dev_in,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(add_dev_err, CliError::CapabilityDenied(_)),
            "mode {mode}: workspace add-device must fail closed, got {add_dev_err:?}"
        );

        // 1c. `workspace rotate-wkek`
        h.advance_totp_window();
        let mut rot_in = ScriptedSecretInput::from_stdin_lines([
            alice.passphrase.clone(),
            h.generate_totp_code(&alice.totp_secret),
        ]);
        let rot_err = h
            .run_cli(
                &alice.config_dir,
                &[
                    "workspace",
                    "rotate-wkek",
                    "--workspace-id",
                    &ws_id,
                    "--device-id",
                    "dev_alice_pin_v2",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut rot_in,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(rot_err, CliError::CapabilityDenied(_)),
            "mode {mode}: workspace rotate-wkek must fail closed, got {rot_err:?}"
        );
        // Manifest MUST remain at wk_version == 1 (zero committed rotation).
        assert_eq!(
            h.key_vault
                .find_workspace_current_wk_version(&core_ws_id)
                .await
                .unwrap(),
            Some(1),
            "mode {mode}: failed rotate-wkek must not advance wk_version"
        );

        // 1d. `encrypt --restricted` (`collect_target_device_pubkeys`)
        let blocked_res_id = format!("res_blocked_pin_mode_{mode}");
        h.advance_totp_window();
        let mut enc_in = ScriptedSecretInput::from_stdin_lines([
            alice.passphrase.clone(),
            h.generate_totp_code(&alice.totp_secret),
        ]);
        let enc_err = h
            .run_cli(
                &alice.config_dir,
                &[
                    "encrypt",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    &blocked_res_id,
                    "--input",
                    &secret_file.display().to_string(),
                    "--virtual-path",
                    &format!("/Restricted/Pinned_{mode}.txt"),
                    "--restricted",
                    "--device-id",
                    "dev_alice_pin_v2",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut enc_in,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(enc_err, CliError::CapabilityDenied(_)),
            "mode {mode}: encrypt --restricted must fail closed, got {enc_err:?}"
        );
        assert!(
            h.key_vault
                .list_wrapped_envelopes(
                    &core_ws_id,
                    &ResourceId::new(&blocked_res_id).unwrap(),
                    None,
                    false,
                )
                .await
                .unwrap()
                .is_empty(),
            "mode {mode}: failed encrypt --restricted must commit zero envelopes"
        );

        // 1e. Team-pool `encrypt --require-pq` (`ensure_workspace_members_pq_only`)
        let blocked_team_res_id = format!("res_blocked_team_pin_mode_{mode}");
        h.advance_totp_window();
        let mut team_enc_in = ScriptedSecretInput::from_stdin_lines([
            alice.passphrase.clone(),
            h.generate_totp_code(&alice.totp_secret),
        ]);
        let team_enc_err = h
            .run_cli(
                &alice.config_dir,
                &[
                    "encrypt",
                    "--workspace-id",
                    &ws_id,
                    "--resource-id",
                    &blocked_team_res_id,
                    "--input",
                    &secret_file.display().to_string(),
                    "--virtual-path",
                    &format!("/Team/Pinned_{mode}.txt"),
                    "--require-pq",
                    "--device-id",
                    "dev_alice_pin_v2",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut team_enc_in,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(team_enc_err, CliError::CapabilityDenied(_)),
            "mode {mode}: team-pool encrypt --require-pq must fail closed, got {team_enc_err:?}"
        );
        assert!(
            h.key_vault
                .find_opaque_resource(&core_ws_id, &ResourceId::new(&blocked_team_res_id).unwrap())
                .await
                .unwrap()
                .is_none(),
            "mode {mode}: failed team-pool encrypt --require-pq must commit zero resources"
        );
    }
}

#[tokio::test]
async fn cli_require_pq_preflights_rotate_wkek_and_enforces_team_pool_and_rotate_all() {
    let h = PqCliHarness::spawn(false).await;
    let mut admin = h.bootstrap_admin().await;

    let owner_pq = h
        .enroll_user(
            "owner_preflight",
            "owner_preflight@veil.test",
            "OwnerPreflight!2026",
            "dev_owner_preflight_pq",
            "OwnerPreflightKs!2026",
            false,
        )
        .await;
    let bob_pq = h
        .enroll_user(
            "bob_preflight",
            "bob_preflight@veil.test",
            "BobPreflight!2026",
            "dev_bob_preflight_pq",
            "BobPreflightKs!2026",
            false,
        )
        .await;
    let carol_classic = h
        .enroll_user(
            "carol_preflight",
            "carol_preflight@veil.test",
            "CarolPreflight!2026",
            "dev_carol_preflight_v1",
            "CarolPreflightKs!2026",
            true,
        )
        .await;

    // Owner creates PQ workspace and onboards both Bob (PQ Editor) and Carol (legacy classical Editor).
    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner_pq.totp_secret),
        owner_pq.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Mixed Fleet Preflight Vault",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &ws_id, &owner_pq.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner_pq.totp_secret),
        owner_pq.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &owner_pq.config_dir,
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
        .await
        .unwrap();

    for member in [&bob_pq, &carol_classic] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            owner_pq.passphrase.clone(),
            h.generate_totp_code(&owner_pq.totp_secret),
        ]);
        let _ = h
            .run_cli(
                &owner_pq.config_dir,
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
            .await
            .unwrap();
    }

    // Upload an initial team-pool document (without --require-pq).
    let staging = tempfile::tempdir().unwrap();
    let doc1 = staging.path().join("doc1.txt");
    fs::write(&doc1, b"Team doc v1").unwrap();
    h.advance_totp_window();
    let mut up1_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let doc1_res_id = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc1.display().to_string(),
                "--virtual-path",
                "/Team/Doc1.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut up1_in,
        )
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Pre-flight check: `rotate-wkek --remove-member <bob_pq> --require-pq` MUST fail closed
    //    because remaining member `carol_classic` holds a classical device, AND `bob_pq` MUST NOT
    //    have been revoked (zero partial revocation)!
    h.advance_totp_window();
    let mut preflight_fail_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let preflight_err = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &bob_pq.user_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut preflight_fail_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(preflight_err, CliError::CapabilityDenied(_)),
        "expected CapabilityDenied from rotate-wkek pre-flight, got {preflight_err:?}"
    );

    // Verify Bob STILL retains active workspace membership and can still open Doc1!
    let out_dir = tempfile::tempdir().unwrap();
    let bob_out = out_dir.path().join("bob_still_active.txt");
    h.advance_totp_window();
    let mut bob_open_in = ScriptedSecretInput::from_stdin_lines([
        bob_pq.passphrase.clone(),
        h.generate_totp_code(&bob_pq.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &bob_pq.config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &doc1_res_id,
                "--output",
                &bob_out.display().to_string(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_open_in,
        )
        .await
        .unwrap();
    assert_eq!(fs::read(&bob_out).unwrap(), b"Team doc v1");

    // 2. Mixed-fleet team-pool `encrypt --require-pq` and `rotate-all --require-pq` MUST fail
    //    closed for BOTH Owner AND non-owner Editor while Carol holds a legacy classical device/envelope!
    let doc2 = staging.path().join("doc2.txt");
    fs::write(&doc2, b"Team doc v2 require-pq").unwrap();

    h.advance_totp_window();
    let mut owner_enc_pq_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let owner_enc_err = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc2.display().to_string(),
                "--virtual-path",
                "/Team/Doc2.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut owner_enc_pq_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(owner_enc_err, CliError::CapabilityDenied(_)),
        "Owner team-pool encrypt --require-pq must fail on mixed fleet, got {owner_enc_err:?}"
    );

    h.advance_totp_window();
    let mut bob_enc_pq_in = ScriptedSecretInput::from_stdin_lines([
        bob_pq.passphrase.clone(),
        h.generate_totp_code(&bob_pq.totp_secret),
    ]);
    let bob_enc_err = h
        .run_cli(
            &bob_pq.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc2.display().to_string(),
                "--virtual-path",
                "/Team/Doc2Bob.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_enc_pq_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(bob_enc_err, CliError::CapabilityDenied(_)),
        "Editor team-pool encrypt --require-pq must fail on mixed fleet, got {bob_enc_err:?}"
    );

    h.advance_totp_window();
    let mut rot_all_fail_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let rot_all_err = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--force",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_all_fail_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(rot_all_err, CliError::CapabilityDenied(_)),
        "rotate-all --require-pq must fail on mixed fleet, got {rot_all_err:?}"
    );

    // 3. Remove `carol_classic` via `rotate-wkek --remove-member <carol> --require-pq` -> SUCCEEDS!
    h.advance_totp_window();
    let mut rot_ok_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let rot_ok = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &ws_id,
                "--remove-member",
                &carol_classic.user_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_ok_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_ok["new_wk_version"], 2);

    // 4. Now Owner `encrypt --require-pq`, Editor `encrypt --require-pq`, and `rotate-all --require-pq` ALL succeed!
    h.advance_totp_window();
    let mut owner_enc_ok_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc2.display().to_string(),
                "--virtual-path",
                "/Team/Doc2.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut owner_enc_ok_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut bob_enc_ok_in = ScriptedSecretInput::from_stdin_lines([
        bob_pq.passphrase.clone(),
        h.generate_totp_code(&bob_pq.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &bob_pq.config_dir,
            &[
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc2.display().to_string(),
                "--virtual-path",
                "/Team/Doc2Bob.txt",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_enc_ok_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut rot_all_ok_in = ScriptedSecretInput::from_stdin_lines([
        owner_pq.passphrase.clone(),
        h.generate_totp_code(&owner_pq.totp_secret),
    ]);
    let rot_all_ok = h
        .run_cli(
            &owner_pq.config_dir,
            &[
                "workspace",
                "rotate-all",
                "--workspace-id",
                &ws_id,
                "--force",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_all_ok_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_all_ok["wk_version"], 2);
    assert!(rot_all_ok["rotated_documents"].as_u64().unwrap() >= 3);
}

#[tokio::test]
async fn rotate_wkek_require_pq_forwards_flag_and_triggers_server_409_classical_blocker() {
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::Request;
    use axum::response::Response;

    struct RotateInterceptProxy {
        upstream: String,
        http: reqwest::Client,
        key_vault: Arc<InMemoryKeyVaultStore>,
        clock: Arc<TestClock>,
        captured_rotate_bodies: Arc<Mutex<Vec<Value>>>,
        inject_device_on_rotate: Arc<Mutex<Option<(String, String)>>>,
    }

    async fn intercept_handler(
        State(state): State<Arc<RotateInterceptProxy>>,
        req: Request<Body>,
    ) -> Response {
        let method = req.method().clone();
        let uri = req.uri().clone();
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
        let headers = req.headers().clone();
        let body_bytes = axum::body::to_bytes(req.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap_or_default();

        if method == axum::http::Method::POST && uri.path() == "/v1/keys/rotate" {
            let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
            state.captured_rotate_bodies.lock().unwrap().push(parsed);

            let maybe_inject = state.inject_device_on_rotate.lock().unwrap().take();
            if let Some((target_user_id, device_id)) = maybe_inject {
                let kp = ClientKeyPair::generate(MemoryLockPolicy::NoLock).unwrap();
                let rec = DevicePublicKeyRecord {
                    device_id: DeviceId::new(&device_id).unwrap(),
                    user_id: UserId::new(&target_user_id).unwrap(),
                    public_key_x25519: *kp.public_key().as_bytes(),
                    public_key_mlkem768: None,
                    public_key_ed25519: None,
                    algorithm: DevicePublicKeyAlgorithm::X25519,
                    trust_posture: DeviceTrustPosture::Untrusted,
                    hardware_isolation_posture: HardwareIsolationPosture::SoftwareOnly,
                    label: None,
                    status: DeviceKeyStatus::Active,
                    enrolled_at: state.clock.now(),
                    revoked_at: None,
                };
                state.key_vault.register_device_key(rec).await.unwrap();
            }
        }

        let mut out_req = state.http.request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
            format!("{}{}", state.upstream, path_and_query),
        );
        for (name, val) in &headers {
            if name != axum::http::header::HOST {
                out_req = out_req.header(name.as_str(), val.as_bytes());
            }
        }
        let upstream_resp = out_req.body(body_bytes.to_vec()).send().await.unwrap();
        let status = axum::http::StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
        let resp_headers = upstream_resp.headers().clone();
        let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
        let mut builder = Response::builder().status(status);
        for (name, val) in &resp_headers {
            if let Ok(v) = axum::http::HeaderValue::from_bytes(val.as_bytes()) {
                builder = builder.header(name.as_str(), v);
            }
        }
        builder.body(Body::from(resp_bytes)).unwrap()
    }

    fn count_blobs(ws_dir: &Path) -> usize {
        fs::read_dir(ws_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .count()
    }

    // Spawn server with VEIL_REQUIRE_PQ_HYBRID_KEM=false so ONLY client `require_pq: true` enables strict PQ.
    let mut h = PqCliHarness::spawn(false).await;
    let upstream_url = h.server_url.clone();

    let captured_rotate_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let inject_device_on_rotate: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let proxy_state = Arc::new(RotateInterceptProxy {
        upstream: upstream_url,
        http: Client::new(),
        key_vault: Arc::clone(&h.key_vault),
        clock: Arc::clone(&h.clock),
        captured_rotate_bodies: Arc::clone(&captured_rotate_bodies),
        inject_device_on_rotate: Arc::clone(&inject_device_on_rotate),
    });
    let proxy_router = Router::new()
        .fallback(intercept_handler)
        .with_state(proxy_state);
    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_handle = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });
    h.server_url = format!("http://{proxy_addr}");

    let mut admin = h.bootstrap_admin().await;
    let owner = h
        .enroll_user(
            "s183_pq_owner",
            "s183_pq_owner@veil.test",
            "PqOwnerPass!2026",
            "dev_s183_pq_owner",
            "PqOwnerDev!1",
            false,
        )
        .await;
    let bob = h
        .enroll_user(
            "s183_pq_bob",
            "s183_pq_bob@veil.test",
            "PqBobPass!2026",
            "dev_s183_pq_bob",
            "PqBobDev!1",
            false,
        )
        .await;

    // Enroll a second temporary owner device in its own config dir so revoking it transitions the workspace to stale.
    let temp_cfg = h.work_dir.path().join("cfg_s183_pq_owner_temp");
    fs::create_dir_all(&temp_cfg).unwrap();
    h.advance_totp_window();
    let mut temp_login_in = ScriptedSecretInput::from_stdin_lines([
        "PqOwnerPass!2026".to_owned(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    h.run_cli(
        &temp_cfg,
        &[
            "login",
            "--email",
            "s183_pq_owner@veil.test",
            "--password-stdin",
            "--totp-stdin",
        ],
        &mut temp_login_in,
    )
    .await
    .unwrap();
    h.advance_totp_window();
    let mut temp_in = ScriptedSecretInput::from_stdin_lines([
        "PqOwnerTempDev!1".to_owned(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    h.run_cli(
        &temp_cfg,
        &[
            "device",
            "enroll",
            "--device-id",
            "dev_s183_pq_owner_temp",
            "--totp-stdin",
            "--passphrase-stdin",
        ],
        &mut temp_in,
    )
    .await
    .unwrap();

    let ws_id = "ws_00000000-0000-4000-8000-00000000183c";
    h.assign_role(&mut admin, ws_id, &owner.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let create_json = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Strict PQ Intercept Vault",
                "--workspace-id",
                ws_id,
                "--device-id",
                &owner.device_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_dir = PathBuf::from(create_json["workspace_dir"].as_str().unwrap());

    h.advance_totp_window();
    let mut add_bob_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    h.run_cli(
        &owner.config_dir,
        &[
            "workspace",
            "add-member",
            "--workspace-id",
            ws_id,
            "--user-id",
            &bob.user_id,
            "--role",
            "editor",
            "--device-id",
            &owner.device_id,
            "--passphrase-stdin",
            "--totp-stdin",
        ],
        &mut add_bob_in,
    )
    .await
    .unwrap();

    // Revoke temporary owner device -> workspace becomes stale.
    h.advance_totp_window();
    let mut rev_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    h.run_cli(
        &owner.config_dir,
        &[
            "device",
            "revoke",
            "--device-id",
            "dev_s183_pq_owner_temp",
            "--caller-device-id",
            &owner.device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ],
        &mut rev_in,
    )
    .await
    .unwrap();

    let blobs_before = count_blobs(&ws_dir);
    assert_eq!(blobs_before, 1);

    // 1. Arm proxy to inject a concurrent classical x25519 device for Bob right when POST /v1/keys/rotate arrives.
    *inject_device_on_rotate.lock().unwrap() =
        Some((bob.user_id.clone(), "dev_bob_concurrent_v1".to_owned()));
    h.advance_totp_window();
    let mut strict_rot_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let strict_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                ws_id,
                "--device-id",
                &owner.device_id,
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut strict_rot_in,
        )
        .await
        .unwrap_err();
    assert_eq!(strict_err.http_status(), Some(409));
    assert_eq!(
        strict_err.server_code(),
        Some("CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION"),
        "expected live server 409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION, got: {strict_err:?}"
    );
    assert_eq!(
        count_blobs(&ws_dir),
        blobs_before,
        "uncommitted staged manifest blob MUST be deleted on definitive 409 rejection"
    );

    // Verify wire body carried `"require_pq": true`.
    {
        let bodies = captured_rotate_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0].get("require_pq"), Some(&json!(true)));
    }

    // Verify workspace remains stale at wk_version == 1.
    h.advance_totp_window();
    let mut st_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let st_json = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--device-id",
                &owner.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_json["wk_version"], 1);
    assert_eq!(st_json["wkek_epoch_status"], "stale");

    // 2. Negative control (NO --require-pq): inject another concurrent classical device on POST /v1/keys/rotate.
    // Wire JSON MUST omit `require_pq`, server returns 409 ROTATION_ROSTER_INCOMPLETE (not CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION),
    // and staged manifest blob is again rolled back cleanly.
    *inject_device_on_rotate.lock().unwrap() =
        Some((bob.user_id.clone(), "dev_bob_concurrent_v2".to_owned()));
    h.advance_totp_window();
    let mut non_strict_rot_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let roster_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                ws_id,
                "--device-id",
                &owner.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut non_strict_rot_in,
        )
        .await
        .unwrap_err();
    assert_eq!(roster_err.http_status(), Some(409));
    assert_eq!(
        roster_err.server_code(),
        Some("ROTATION_ROSTER_INCOMPLETE"),
        "without --require-pq, concurrent device must return 409 ROTATION_ROSTER_INCOMPLETE, got: {roster_err:?}"
    );
    assert_eq!(
        count_blobs(&ws_dir),
        blobs_before,
        "uncommitted staged manifest blob MUST be deleted on 409 ROTATION_ROSTER_INCOMPLETE"
    );
    {
        let bodies = captured_rotate_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[1].get("require_pq").is_none());
    }

    proxy_handle.abort();
}
