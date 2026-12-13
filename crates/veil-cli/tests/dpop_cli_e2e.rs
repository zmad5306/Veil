//! Milestone 3 (ADR-005 Story 1) end-to-end integration tests for `veil-cli` Keystore v3
//! (`X25519 + ML-KEM-768 + Ed25519 DPoP`) and unified `VeilApiClient` per-request `DPoP`
//! signing under strict `VEIL_REQUIRE_DEVICE_POP=true` enforcement.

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
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Duration, Utc};
use clap::Parser as _;
use reqwest::Client;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{
    Cli, CliClock, CliError, DEVICE_ID_HEADER, DPOP_HEADER, EncryptedDeviceKeystore,
    KEYSTORE_FORMAT_VERSION_V3, ScriptedSecretInput, SecretText, SessionStore, VeilApiClient,
    run_cli_with_io_and_clock, verify_server_device_against_local_keystore,
};
use veil_core::dpop::{
    DPOP_NONCE_LEN, build_http_dpop_transcript, encode_b64url_nopad, format_dpop_proof_header,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{CryptoError, KdfParams, PurgeRegistry};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "m3-dpop-cli-e2e-bootstrap-token-32b";

struct DpopCliHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

struct AdminActor {
    access_token: String,
    totp_secret: String,
}

struct EnrolledUser {
    user_id: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

#[derive(Debug)]
struct CliRunOutput {
    stdout: String,
}

impl CliRunOutput {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|err| {
            panic!(
                "expected JSON CLI output, got error `{err}` for stdout:\n{}",
                self.stdout
            )
        })
    }
}

impl DpopCliHarness {
    async fn spawn() -> Self {
        let clock = Arc::new(TestClock::new(Utc::now()));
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
    ) -> Result<CliRunOutput, CliError> {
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
        Ok(CliRunOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
        })
    }

    async fn run_cli_without_storage(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CliRunOutput, CliError> {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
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
        Ok(CliRunOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
        })
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let email = "admin@veil.test";
        let password = "AdminBootstrapPassword!2026";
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
            access_token: access,
            totp_secret: secret,
        }
    }

    async fn admin_dpop_enroll_and_assign_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        target_user_id: &str,
        role: &str,
    ) {
        // Under strict `VEIL_REQUIRE_DEVICE_POP=true`, even admin role assignment routes
        // require a v3 DPoP device! Provision/reuse an admin CLI config dir once on work_dir.
        let admin_cfg = self.work_dir.path().join("cfg_admin_dpop");
        let admin_dev = DeviceId::new("dev_admin_dpop_01").unwrap();
        let admin_pass = "AdminDpopPass!2026";
        if !admin_cfg.exists() {
            fs::create_dir_all(&admin_cfg).unwrap();
            self.advance_totp_window();
            let code = self.generate_totp_code(&admin.totp_secret);
            let mut login_in =
                ScriptedSecretInput::from_stdin_lines(["AdminBootstrapPassword!2026", &code]);
            self.run_cli(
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
            .await
            .unwrap();

            self.advance_totp_window();
            let code2 = self.generate_totp_code(&admin.totp_secret);
            let mut enroll_in = ScriptedSecretInput::from_stdin_lines([admin_pass, &code2]);
            self.run_cli(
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
            .await
            .unwrap();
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
        sess.access_token
            .expose_secret()
            .clone_into(&mut admin.access_token);
        sess.purge();
    }

    async fn enroll_user(
        &self,
        tag: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{tag}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let user_id = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await
            .unwrap()
            .json()["user_id"]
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
            .await
            .unwrap();

        let mut totp_in = ScriptedSecretInput::from_stdin_lines([password]);
        let totp_secret = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut totp_in,
            )
            .await
            .unwrap()
            .json()["secret_base32"]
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
            .await
            .unwrap();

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
            .await
            .unwrap()
            .json();
        assert_eq!(dev_json["algorithm"], "x25519-mlkem768");
        assert!(
            dev_json["public_key_ed25519_b64"].as_str().is_some(),
            "v3 enroll must report public_key_ed25519_b64"
        );

        let ks_path = PathBuf::from(dev_json["keystore_path"].as_str().unwrap());
        let ks = EncryptedDeviceKeystore::load(&ks_path).unwrap();
        assert_eq!(ks.format_version, KEYSTORE_FORMAT_VERSION_V3);
        assert!(ks.has_signing_key());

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
async fn cli_v3_dpop_enforced_full_lifecycle_stolen_bearer_replay_and_pinning_rejection() {
    let h = DpopCliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "alice_dpop",
            "alice_dpop@veil.test",
            "AliceDpopPass!2026",
            "dev_alice_v3",
            "AliceV3KeyPass!2026",
        )
        .await;
    let bob = h
        .enroll_user(
            "bob_dpop",
            "bob_dpop@veil.test",
            "BobDpopPass!2026",
            "dev_bob_v3",
            "BobV3KeyPass!2026",
        )
        .await;

    // 1. Classical-only enrollment without self-PoP is REJECTED fail-closed under VEIL_REQUIRE_DEVICE_POP=true.
    let classic_cfg = h.work_dir.path().join("cfg_classic_rejected");
    fs::create_dir_all(&classic_cfg).unwrap();
    let mut reg_c = ScriptedSecretInput::from_stdin_lines(["ClassicPw!2026"]);
    h.run_cli(
        &classic_cfg,
        &[
            "register",
            "--email",
            "classic@veil.test",
            "--password-stdin",
        ],
        &mut reg_c,
    )
    .await
    .unwrap();
    let mut login_c = ScriptedSecretInput::from_stdin_lines(["ClassicPw!2026"]);
    h.run_cli(
        &classic_cfg,
        &["login", "--email", "classic@veil.test", "--password-stdin"],
        &mut login_c,
    )
    .await
    .unwrap();
    let mut totp_c = ScriptedSecretInput::from_stdin_lines(["ClassicPw!2026"]);
    let totp_c_sec = h
        .run_cli(
            &classic_cfg,
            &["totp", "enroll", "--password-stdin"],
            &mut totp_c,
        )
        .await
        .unwrap()
        .json()["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut empty_c = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let c_code = h.generate_totp_code(&totp_c_sec);
    h.run_cli(
        &classic_cfg,
        &["totp", "confirm", "--code", &c_code],
        &mut empty_c,
    )
    .await
    .unwrap();
    h.advance_totp_window();
    let c_code2 = h.generate_totp_code(&totp_c_sec);
    let mut enroll_c = ScriptedSecretInput::from_stdin_lines(["ClassicKs!2026", &c_code2]);
    let classic_err = h
        .run_cli(
            &classic_cfg,
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_classic_denied",
                "--classical-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enroll_c,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            classic_err,
            CliError::Server {
                status: 400 | 401,
                ..
            }
        ),
        "classical-only enrollment must fail closed under VEIL_REQUIRE_DEVICE_POP=true, got {classic_err:?}"
    );
    assert!(
        !SessionStore::new(classic_cfg)
            .device_keystore_path(&DeviceId::new("dev_classic_denied").unwrap())
            .exists(),
        "rejected enrollment must write zero local keystore file"
    );

    // 2. Full CLI workflow under strict VEIL_REQUIRE_DEVICE_POP=true:
    //    workspace create -> assign owner -> mount -> encrypt -> list -> open -> update -> share -> Bob open.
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
                "DPoP Strict Vault",
                "--require-pq",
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

    h.admin_dpop_enroll_and_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;
    h.admin_dpop_enroll_and_assign_role(&mut admin, &ws_id, &bob.user_id, "editor")
        .await;

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    h.run_cli(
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
    .await
    .unwrap();

    let staging = tempfile::tempdir().unwrap();
    let v1_path = staging.path().join("memo_v1.txt");
    fs::write(&v1_path, b"STRICT_DPOP_V1_PLAINTEXT").unwrap();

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
                &v1_path.display().to_string(),
                "--virtual-path",
                "/Board/Memo.txt",
                "--restricted",
                "--require-pq",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json()["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Update v1 -> v2 under strict DPoP.
    let v2_path = staging.path().join("memo_v2.txt");
    fs::write(&v2_path, b"STRICT_DPOP_V2_PLAINTEXT").unwrap();
    h.advance_totp_window();
    let mut upd_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let upd_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "update",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--input",
                &v2_path.display().to_string(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upd_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(upd_json["new_key_version"], 2);

    // Share restricted doc with Bob (exercises paginated GET /devices/public-keys with RFC 3986
    // canonical query params + POST /share under strict DPoP!).
    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let share_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(share_json["shared_envelopes"], 1);

    // Bob opens the shared v2 document under strict DPoP!
    let bob_out = staging.path().join("bob_recovered.txt");
    h.advance_totp_window();
    let mut bob_open_in = ScriptedSecretInput::from_stdin_lines([
        bob.passphrase.clone(),
        h.generate_totp_code(&bob.totp_secret),
    ]);
    h.run_cli(
        &bob.config_dir,
        &[
            "open",
            "--workspace-id",
            &ws_id,
            "--resource-id",
            &res_id,
            "--output",
            &bob_out.display().to_string(),
            "--passphrase-stdin",
            "--totp-stdin",
        ],
        &mut bob_open_in,
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&bob_out).unwrap(), b"STRICT_DPOP_V2_PLAINTEXT");

    // 3. Stolen bearer token WITHOUT DPoP MUST fail closed with `401 DPOP_PROOF_MISSING`
    //    across protected routes (`list_workspace_roles`, `get_user_device_public_keys_page`,
    //    AND `POST /v1/auth/refresh`)!
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let mut alice_sess = alice_store.load_for_server(&h.server_url).unwrap();
    let raw_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock());
    let stolen_roles_err = raw_api
        .list_workspace_roles(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            stolen_roles_err,
            CliError::Server { status: 401, ref code, .. } if code == "DPOP_PROOF_MISSING"
        ),
        "stolen bearer on list_workspace_roles must return 401 DPOP_PROOF_MISSING, got {stolen_roles_err:?}"
    );
    let stolen_pk_err = raw_api
        .get_user_device_public_keys_page(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &UserId::new(&bob.user_id).unwrap(),
            &WorkspaceId::new(&ws_id).unwrap(),
            Some(&ResourceId::new(&res_id).unwrap()),
            &DeviceId::new(&alice.device_id).unwrap(),
            Some(50),
            Some(0),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            stolen_pk_err,
            CliError::Server { status: 401, ref code, .. } if code == "DPOP_PROOF_MISSING"
        ),
        "stolen bearer on get_user_device_public_keys_page must return 401 DPOP_PROOF_MISSING, got {stolen_pk_err:?}"
    );
    let stolen_refresh_err = raw_api
        .refresh(&alice_sess.refresh_token)
        .await
        .unwrap_err();
    assert!(
        matches!(
            stolen_refresh_err,
            CliError::Server { status: 401, ref code, .. } if code == "DPOP_PROOF_MISSING"
        ),
        "stolen refresh token without DPoP must return 401 DPOP_PROOF_MISSING, got {stolen_refresh_err:?}"
    );

    // 4. Replaying an exact signed `X-Veil-DPoP` header fails closed with `401 DPOP_REPLAY_DETECTED`,
    //    and signing with Bob's keypair against Alice's session fails closed (`403 DPOP_SESSION_DEVICE_MISMATCH`).
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let alice_ks =
        EncryptedDeviceKeystore::load(&alice_store.device_keystore_path(&alice_dev_id)).unwrap();
    let reg = PurgeRegistry::new();
    let alice_kp = reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.passphrase), &reg)
            .unwrap(),
    );

    let roles_path = format!("/v1/policies/{ws_id}/roles?include_revoked=false");
    let ts = h.clock.now().timestamp();
    let nonce = [0x9au8; DPOP_NONCE_LEN];
    let nonce_b64 = encode_b64url_nopad(&nonce);
    let transcript = build_http_dpop_transcript(
        "GET",
        &roles_path,
        alice_dev_id.as_str(),
        &ts.to_string(),
        &nonce_b64,
        alice_sess.access_token.expose_secret().as_bytes(),
        alice_sess
            .step_up_token
            .as_ref()
            .unwrap()
            .expose_secret()
            .as_bytes(),
        b"",
    );
    let sig = alice_kp.with_lock(|kp| kp.sign_ed25519(&transcript).unwrap());
    let proof_header = format_dpop_proof_header(ts, &nonce, &sig).unwrap();

    let first_resp = h
        .http
        .get(h.url(&roles_path))
        .bearer_auth(alice_sess.access_token.expose_secret())
        .header(
            veil_cli::STEP_UP_HEADER,
            alice_sess.step_up_token.as_ref().unwrap().expose_secret(),
        )
        .header(DEVICE_ID_HEADER, alice_dev_id.as_str())
        .header(DPOP_HEADER, &proof_header)
        .send()
        .await
        .unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);

    let replay_resp = h
        .http
        .get(h.url(&roles_path))
        .bearer_auth(alice_sess.access_token.expose_secret())
        .header(
            veil_cli::STEP_UP_HEADER,
            alice_sess.step_up_token.as_ref().unwrap().expose_secret(),
        )
        .header(DEVICE_ID_HEADER, alice_dev_id.as_str())
        .header(DPOP_HEADER, &proof_header)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
    let replay_body: Value = replay_resp.json().await.unwrap();
    assert_eq!(replay_body["error"]["code"], "DPOP_REPLAY_DETECTED");

    // Cross-device DPoP mismatch (Bob's keypair + Alice's bearer token).
    let bob_store = SessionStore::new(bob.config_dir.clone());
    let bob_dev_id = DeviceId::new(&bob.device_id).unwrap();
    let bob_ks =
        EncryptedDeviceKeystore::load(&bob_store.device_keystore_path(&bob_dev_id)).unwrap();
    let bob_kp = reg.register_secret(
        bob_ks
            .unlock(&SecretText::new(&bob.passphrase), &reg)
            .unwrap(),
    );
    let wrong_dev_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(bob_dev_id, bob_kp);
    let wrong_dev_err = wrong_dev_api
        .list_workspace_roles(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            wrong_dev_err,
            CliError::Server { status: 403, ref code, .. }
                if code == "DPOP_SESSION_DEVICE_MISMATCH" || code == "DPOP_DEVICE_NOT_OWNED"
        ),
        "cross-device DPoP must fail closed with 403, got {wrong_dev_err:?}"
    );

    // 5. Local keystore pinning MUST fail closed on tampered `public_key_ed25519_b64`!
    let server_alice = h
        .key_vault
        .find_device_key(&alice_dev_id)
        .await
        .unwrap()
        .unwrap();
    let mut tampered_dto = veil_cli::DeviceKeyDto {
        device_id: alice.device_id.clone(),
        user_id: alice.user_id.clone(),
        public_key_b64: server_alice.public_key_b64(),
        algorithm: server_alice.algorithm.as_db_str().to_owned(),
        public_key_mlkem768_b64: server_alice.public_key_mlkem768_b64(),
        public_key_ed25519_b64: Some(BASE64_STANDARD.encode([0x55u8; 32])),
        trust_posture: "trusted".to_owned(),
        hardware_isolation_posture: "software_only".to_owned(),
        label: None,
        status: "active".to_owned(),
        enrolled_at: h.clock.now(),
        revoked_at: None,
    };
    let pin_err = verify_server_device_against_local_keystore(
        &alice_store,
        &alice.user_id,
        &alice_dev_id,
        &tampered_dto,
    )
    .unwrap_err();
    assert!(
        matches!(pin_err, CliError::CapabilityDenied(_)),
        "tampered Ed25519 DPoP pubkey must fail closed, got {pin_err:?}"
    );
    tampered_dto.public_key_ed25519_b64 = None;
    let downgrade_err = verify_server_device_against_local_keystore(
        &alice_store,
        &alice.user_id,
        &alice_dev_id,
        &tampered_dto,
    )
    .unwrap_err();
    assert!(
        matches!(downgrade_err, CliError::CapabilityDenied(_)),
        "stripped Ed25519 DPoP pubkey on v3 keystore must fail closed, got {downgrade_err:?}"
    );

    // 6. Revoking Alice's v3 device succeeds with DPoP and cascade-revokes Alice's bound session!
    h.advance_totp_window();
    let mut revoke_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let rev_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                &alice.device_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut revoke_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rev_json["status"], "revoked");
    assert_eq!(rev_json["affected_stale_workspace_ids"], json!([ws_id]));

    let post_revoke_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(h.cli_clock())
        .with_dpop_signer(alice_dev_id, alice_kp.clone());
    let post_revoke_err = post_revoke_api
        .list_workspace_roles(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            post_revoke_err,
            CliError::Server {
                status: 401 | 403,
                ..
            }
        ),
        "revoked device session must fail closed, got {post_revoke_err:?}"
    );

    // 7. Purged UnlockedDeviceKeypair handle MUST fail closed locally with SecretPurged!
    alice_kp.purge_now();
    let purged_err = post_revoke_api
        .list_workspace_roles(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(purged_err, CliError::Crypto(CryptoError::SecretPurged)),
        "purged DPoP signer must fail closed with SecretPurged, got {purged_err:?}"
    );

    alice_sess.purge();
    let _ = reg.on_file_close();
}

#[tokio::test]
async fn cli_dpop_clock_skew_auto_calibrates_single_retry_and_date_header_fallback() {
    let h = DpopCliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;
    let alice = h
        .enroll_user(
            "alice_skew",
            "alice_skew@veil.test",
            "AliceSkewPass!2026",
            "dev_alice_skew_v3",
            "AliceSkewKs!2026",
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
                "Skew Vault",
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
    h.admin_dpop_enroll_and_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    // Construct a fresh VeilApiClient whose local clock is skewed +300s (5 minutes ahead of server,
    // far outside the 60s skew tolerance!) with ZERO prior `me()` calibration.
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let mut alice_sess = alice_store.load_for_server(&h.server_url).unwrap();
    let alice_dev_id = DeviceId::new(&alice.device_id).unwrap();
    let alice_ks =
        EncryptedDeviceKeystore::load(&alice_store.device_keystore_path(&alice_dev_id)).unwrap();
    let reg = PurgeRegistry::new();
    let alice_kp = reg.register_secret(
        alice_ks
            .unlock(&SecretText::new(&alice.passphrase), &reg)
            .unwrap(),
    );

    let server_clock = Arc::clone(&h.clock);
    let skewed_clock: CliClock = Arc::new(move || server_clock.now() + Duration::seconds(300));

    let skewed_api = VeilApiClient::new(&h.server_url)
        .unwrap()
        .with_clock(skewed_clock)
        .with_dpop_signer(alice_dev_id.clone(), alice_kp.clone());

    // Refresh step-up, then call `list_workspace_roles` AND `get_user_device_public_keys_page`
    // (with query parameters!). Attempt 0 gets `401 DPOP_CLOCK_SKEW_EXCEEDED`, calibrates via
    // `server_time_utc`, and Attempt 1 succeeds transparently!
    h.advance_totp_window();
    let step = skewed_api
        .totp_verify(
            &alice_sess.access_token,
            &SecretText::new(h.generate_totp_code(&alice.totp_secret)),
        )
        .await
        .unwrap();
    alice_sess.step_up_token = Some(step.step_up_token);

    let roles = skewed_api
        .list_workspace_roles(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &WorkspaceId::new(&ws_id).unwrap(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(roles.roles.len(), 1);

    let pks = skewed_api
        .get_user_device_public_keys_page(
            &alice_sess.access_token,
            alice_sess.step_up_token.as_ref(),
            &UserId::new(&alice.user_id).unwrap(),
            &WorkspaceId::new(&ws_id).unwrap(),
            None,
            &alice_dev_id,
            Some(50),
            Some(0),
        )
        .await
        .unwrap();
    assert_eq!(pks.devices.len(), 1);
    assert!(pks.devices[0].public_key_ed25519_b64.is_some());

    // Also verify HTTP `Date` header fallback when `server_time_utc` is omitted in `401 DPOP_CLOCK_SKEW_EXCEEDED`!
    let attempts = Arc::new(AtomicUsize::new(0));
    let server_t = DateTime::parse_from_rfc3339("2026-08-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mock_router = Router::new()
        .route(
            "/v1/devices",
            get(
                move |AxumState(counter): AxumState<Arc<AtomicUsize>>, headers: HeaderMap| async move {
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    let dpop_raw = headers
                        .get(DPOP_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .expect("X-Veil-DPoP header must be present");
                    let parsed = veil_core::dpop::parse_dpop_proof_header(dpop_raw).unwrap();
                    if n == 0 {
                        // First attempt is skewed by +300s; respond 401 with ONLY HTTP Date header.
                        assert!((parsed.timestamp_secs - server_t.timestamp()).abs() >= 250);
                        let mut resp_headers = HeaderMap::new();
                        resp_headers.insert(
                            header::DATE,
                            "Sat, 15 Aug 2026 12:00:00 GMT".parse().unwrap(),
                        );
                        (
                            StatusCode::UNAUTHORIZED,
                            resp_headers,
                            axum::Json(json!({
                                "error": {
                                    "code": "DPOP_CLOCK_SKEW_EXCEEDED",
                                    "message": "skew exceeded"
                                }
                            })),
                        )
                            .into_response()
                    } else {
                        // Second attempt MUST have calibrated timestamp matching HTTP Date header!
                        assert!(
                            (parsed.timestamp_secs - server_t.timestamp()).abs() <= 2,
                            "expected calibrated ts near {}, got {}",
                            server_t.timestamp(),
                            parsed.timestamp_secs
                        );
                        (StatusCode::OK, axum::Json(json!({ "devices": [] }))).into_response()
                    }
                },
            ),
        )
        .with_state(Arc::clone(&attempts));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let date_skew_clock: CliClock = Arc::new(move || server_t + Duration::seconds(300));
    let date_api = VeilApiClient::new(&format!("http://{mock_addr}"))
        .unwrap()
        .with_clock(date_skew_clock)
        .with_dpop_signer(alice_dev_id, alice_kp);
    let listed = date_api
        .list_devices(&alice_sess.access_token)
        .await
        .unwrap();
    assert_eq!(listed.devices, []);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    mock_handle.abort();
    alice_sess.purge();
    let _ = reg.on_file_close();
}

#[tokio::test]
async fn cli_dpop_enforced_workspace_status_and_stale_recovery_lifecycle() {
    let h = DpopCliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .enroll_user(
            "dpop_s183_alice",
            "dpop_s183_alice@veil.test",
            "AliceDpop183!2026",
            "dev_dpop_s183_alice",
            "AliceDpopDev183!1",
        )
        .await;
    let bob = h
        .enroll_user(
            "dpop_s183_bob",
            "dpop_s183_bob@veil.test",
            "BobDpop183!2026",
            "dev_dpop_s183_bob",
            "BobDpopDev183!1",
        )
        .await;

    let ws_id = "ws_00000000-0000-4000-8000-00000000183d";
    h.admin_dpop_enroll_and_assign_role(&mut admin, ws_id, &alice.user_id, "owner")
        .await;

    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    h.run_cli(
        &alice.config_dir,
        &[
            "workspace",
            "create",
            "--name",
            "Strict DPoP Status Vault",
            "--workspace-id",
            ws_id,
            "--require-pq",
            "--totp-stdin",
            "--passphrase-stdin",
        ],
        &mut create_in,
    )
    .await
    .unwrap();

    h.advance_totp_window();
    let mut add_bob_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    h.run_cli(
        &alice.config_dir,
        &[
            "workspace",
            "add-member",
            "--workspace-id",
            ws_id,
            "--user-id",
            &bob.user_id,
            "--role",
            "editor",
            "--require-pq",
            "--passphrase-stdin",
            "--totp-stdin",
        ],
        &mut add_bob_in,
    )
    .await
    .unwrap();

    // 1. Active `workspace status` WITH and WITHOUT storage succeeds under strict DPoP!
    h.advance_totp_window();
    let mut st_with_storage_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let st_with = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_with_storage_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_with["wk_version"], 1);
    assert_eq!(st_with["wkek_epoch_status"], "active");
    assert_eq!(st_with["manifest_revision"], 1);

    h.advance_totp_window();
    let mut st_no_storage_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let st_without = h
        .run_cli_without_storage(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_no_storage_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_without["wk_version"], 1);
    assert_eq!(st_without["wkek_epoch_status"], "active");
    assert!(st_without.get("manifest_revision").is_none());

    // 2. Bob revokes his own v3 device under strict DPoP -> ws_id transitions to stale!
    h.advance_totp_window();
    let mut bob_rev_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&bob.totp_secret),
        bob.passphrase.clone(),
    ]);
    let bob_rev = h
        .run_cli(
            &bob.config_dir,
            &[
                "device",
                "revoke",
                "--device-id",
                &bob.device_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut bob_rev_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(bob_rev["affected_stale_workspace_ids"], json!([ws_id]));

    // 3. Alice sees stale status under strict DPoP, rotates WKEK with --require-pq, and verifies active recovery!
    h.advance_totp_window();
    let mut st_stale_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let st_stale = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_stale_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_stale["wkek_epoch_status"], "stale");
    assert_eq!(st_stale["wkek_stale_reason"], "DEVICE_REVOKED");

    h.advance_totp_window();
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let rot_json = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                ws_id,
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
    assert_eq!(rot_json["wkek_epoch_status"], "active");

    h.advance_totp_window();
    let mut st_recovered_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let st_recovered = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "status",
                "--workspace-id",
                ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut st_recovered_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(st_recovered["wk_version"], 2);
    assert_eq!(st_recovered["wkek_epoch_status"], "active");
    assert!(st_recovered["wkek_stale_reason"].is_null());
}
