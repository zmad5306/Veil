//! End-to-end multi-user CLI integration tests for Milestone 5 Story #100:
//! Hierarchical `WKEK -> DEK` key architecture (`O(1)` onboarding, `O(1)` uploads,
//! `--restricted` per-device isolation, `workspace add-member`, `workspace add-device`,
//! `workspace rotate-wkek` with member revocation & historical WKEK chain continuity,
//! and eager `workspace rotate-all`).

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
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::{Cli, CliClock, CliError, ScriptedSecretInput, run_cli_with_io_and_clock};
use veil_crypto::KdfParams;
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-m5-wkek-cli-e2e-bootstrap-2026";

#[derive(Debug)]
struct CmdOutput {
    stdout: String,
    stderr: String,
}

impl CmdOutput {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|err| {
            panic!(
                "expected valid JSON stdout, got {err}\nstdout:\n{}\nstderr:\n{}",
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

struct M5CliHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl M5CliHarness {
    async fn spawn() -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5a".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5a; 32]);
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
            "test@veil.test".to_owned(),
        );
        let now_u64 = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(now_u64)
    }

    async fn run_cli(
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

    async fn bootstrap_admin(&self) -> AdminActor {
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "m5_admin@veil.test",
                "password": "AdminStrongPassword!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": "m5_admin@veil.test",
                "password": "AdminStrongPassword!2026"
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
            .json(&json!({ "current_password": "AdminStrongPassword!2026" }))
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
    ) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cfg_{label}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg_out = self
            .run_cli(
                &config_dir,
                &["--json", "register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await
            .unwrap();
        let user_id = reg_out.json()["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await
            .unwrap();

        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll_out = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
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
        let _ = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await
            .unwrap();

        self.advance_totp_window();
        let enroll_dev_code = self.generate_totp_code(&totp_secret);
        let mut dev_in =
            ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), enroll_dev_code]);
        let _ = self
            .run_cli(
                &config_dir,
                &[
                    "--json",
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
            .unwrap();

        EnrolledUser {
            user_id,
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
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

fn assert_sync_root_zero_plaintext(sync_root: &Path, forbidden_fragments: &[&str]) {
    fn walk(dir: &Path, forbidden: &[&str]) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            for needle in forbidden {
                assert!(
                    !name
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase()),
                    "plaintext fragment `{needle}` leaked in sync filename `{}`",
                    path.display()
                );
            }
            if path.is_dir() {
                walk(&path, forbidden);
            } else {
                let bytes = fs::read(&path).unwrap();
                for needle in forbidden {
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                        "plaintext fragment `{needle}` leaked inside blob `{}`",
                        path.display()
                    );
                }
            }
        }
    }
    walk(sync_root, forbidden_fragments);
}

#[tokio::test]
async fn team_workspace_o1_onboarding_access_restricted_isolation_and_add_device() {
    let h = M5CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    // Enroll non-global-admin Workspace Owner B, Editors A & C, and Viewer D.
    let user_b = h
        .enroll_user(
            "owner_b",
            "owner_b@veil.test",
            "OwnerBPass!2026",
            "dev_b_primary",
            "OwnerBKeyPass!2026",
        )
        .await;
    let user_a = h
        .enroll_user(
            "editor_a",
            "editor_a@veil.test",
            "EditorAPass!2026",
            "dev_a_1",
            "EditorAKeyPass!2026",
        )
        .await;
    let user_d = h
        .enroll_user(
            "viewer_d",
            "viewer_d@veil.test",
            "ViewerDPass!2026",
            "dev_d_1",
            "ViewerDKeyPass!2026",
        )
        .await;

    // User B creates opaque workspace (deferred sync until owner role assigned, then mount syncs).
    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let ws_out = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Engineering Team Pool",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await
        .unwrap();
    let workspace_id = ws_out.json()["workspace_id"].as_str().unwrap().to_owned();
    assert_eq!(ws_out.json()["server_synced"], false);

    // Admin assigns User B as Workspace Owner; User B mounts to sync manifest envelope.
    h.assign_role(&mut admin, &workspace_id, &user_b.user_id, "owner")
        .await;
    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let mount_out = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &workspace_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await
        .unwrap();
    assert_eq!(mount_out.json()["pending_envelope_synced"], true);

    // User B uploads 3 team-pool docs using default O(1) WKEK->DEK wrapping (testing `upload` alias too!).
    let p_txt = b"TEAM_POOL_SPEC_DOC_ALPHA_V1";
    let p_md = b"# Team Wiki\nShared runbook for all editors.\n";
    let p_docx = b"PK\x03\x04FAKE_DOCX_TEAM_PAYLOAD";
    let p_exec = b"RESTRICTED_BOARD_COMPENSATION_DO_NOT_SHARE";

    let f_txt = h.write_fixture("spec.txt", p_txt);
    let f_md = h.write_fixture("runbook.md", p_md);
    let f_docx = h.write_fixture("plan.docx", p_docx);
    let f_exec = h.write_fixture("exec_comp.txt", p_exec);

    let mut team_res_ids = Vec::new();
    for (cmd, file, vpath) in [
        ("encrypt", &f_txt, "/Docs/Spec.txt"),
        ("upload", &f_md, "/Wiki/Runbook.md"),
        ("upload", &f_docx, "/Docs/Plan.docx"),
    ] {
        h.advance_totp_window();
        let mut up_in = ScriptedSecretInput::from_stdin_lines([
            user_b.passphrase.clone(),
            h.generate_totp_code(&user_b.totp_secret),
        ]);
        let out = h
            .run_cli(
                &user_b.config_dir,
                &[
                    "--json",
                    cmd,
                    "--workspace-id",
                    &workspace_id,
                    "--input",
                    file.to_str().unwrap(),
                    "--virtual-path",
                    vpath,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut up_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(out["wrapping_mode"], "workspace_wrapped");
        assert_eq!(out["wk_version"], 1);
        assert_eq!(out["stored_envelopes"], 0);
        team_res_ids.push(out["resource_id"].as_str().unwrap().to_owned());
    }

    // Reject `--recipient-user` without `--restricted`.
    h.advance_totp_window();
    let mut bad_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let bad_err = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "upload",
                "--workspace-id",
                &workspace_id,
                "--input",
                f_exec.to_str().unwrap(),
                "--virtual-path",
                "/Exec/Bad.txt",
                "--recipient-user",
                &user_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bad_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_err, CliError::InvalidInput(_)));

    // User B uploads 1 `--restricted` doc (per-device X25519 envelope strictly for User B).
    h.advance_totp_window();
    let mut restr_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let restr_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "upload",
                "--workspace-id",
                &workspace_id,
                "--input",
                f_exec.to_str().unwrap(),
                "--virtual-path",
                "/Exec/BoardComp.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut restr_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(restr_json["wrapping_mode"], "restricted_device_envelopes");
    assert_eq!(restr_json["stored_envelopes"], 1);
    assert!(restr_json["wk_version"].is_null());
    let restricted_res_id = restr_json["resource_id"].as_str().unwrap().to_owned();

    // Non-global-admin Workspace Owner B onboards Editor A and Viewer D via O(1) `workspace add-member`!
    for (member, role) in [(&user_a, "editor"), (&user_d, "viewer")] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            user_b.passphrase.clone(),
            h.generate_totp_code(&user_b.totp_secret),
        ]);
        let add_json = h
            .run_cli(
                &user_b.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &workspace_id,
                    "--user-id",
                    &member.user_id,
                    "--role",
                    role,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(add_json["assigned_role"], role);
        assert_eq!(add_json["wk_version"], 1);
        assert_eq!(add_json["shared_envelopes"], 1);
    }

    // Per-file `veil share` on a team-pool doc fails closed cleanly.
    h.advance_totp_window();
    let mut bad_share_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let bad_share_err = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &team_res_ids[0],
                "--recipient-user",
                &user_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bad_share_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_share_err, CliError::InvalidInput(_)));

    // User A (Editor) immediately opens ALL 3 team-pool docs via `download` alias!
    for (res_id, expected_pt) in [
        (&team_res_ids[0], p_txt.as_slice()),
        (&team_res_ids[1], p_md.as_slice()),
        (&team_res_ids[2], p_docx.as_slice()),
    ] {
        h.advance_totp_window();
        let mut dl_in = ScriptedSecretInput::from_stdin_lines([
            user_a.passphrase.clone(),
            h.generate_totp_code(&user_a.totp_secret),
        ]);
        let dl_json = h
            .run_cli(
                &user_a.config_dir,
                &[
                    "--json",
                    "download",
                    "--workspace-id",
                    &workspace_id,
                    "--resource-id",
                    res_id,
                    "--inspect-only",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut dl_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(dl_json["wrapping_mode"], "workspace_wrapped");
        assert_eq!(dl_json["wk_version"], 1);
        assert_eq!(dl_json["plaintext_sha256"], sha256_hex(expected_pt));
        assert_eq!(dl_json["access_mode"], "editable");
    }

    // Restricted document isolation: User A (Editor with active WKEK!) CANNOT open `/Exec/BoardComp.txt`!
    h.advance_totp_window();
    let mut a_restr_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let a_restr_err = h
        .run_cli(
            &user_a.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &restricted_res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut a_restr_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(a_restr_err, CliError::CapabilityDenied(_)));

    // Viewer D opens team-pool doc in ViewOnly mode; blocked from `--output` export!
    h.advance_totp_window();
    let mut d_open_in = ScriptedSecretInput::from_stdin_lines([
        user_d.passphrase.clone(),
        h.generate_totp_code(&user_d.totp_secret),
    ]);
    let d_open = h
        .run_cli(
            &user_d.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &team_res_ids[0],
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut d_open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(d_open["access_mode"], "view_only");
    assert_eq!(d_open["plaintext_sha256"], sha256_hex(p_txt));

    let forbidden_export = h.work_dir.path().join("viewer_export_attempt.txt");
    h.advance_totp_window();
    let mut d_exp_in = ScriptedSecretInput::from_stdin_lines([
        user_d.passphrase.clone(),
        h.generate_totp_code(&user_d.totp_secret),
    ]);
    let d_exp_err = h
        .run_cli(
            &user_d.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &team_res_ids[0],
                "--output",
                forbidden_export.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut d_exp_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(d_exp_err, CliError::CapabilityDenied(_)));
    assert!(!forbidden_export.exists());

    // User A (Editor) updates team-pool doc -> O(1) rotation under WKEK v1 (zero per-device fan-out)!
    let p_txt_v2 = b"TEAM_POOL_SPEC_DOC_ALPHA_V2_EDITED_BY_USER_A";
    let f_txt_v2 = h.write_fixture("spec_v2.txt", p_txt_v2);
    h.advance_totp_window();
    let mut upd_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let upd_json = h
        .run_cli(
            &user_a.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &team_res_ids[0],
                "--input",
                f_txt_v2.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upd_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(upd_json["wrapping_mode"], "workspace_wrapped");
    assert_eq!(upd_json["wk_version"], 1);
    assert_eq!(upd_json["new_key_version"], 2);
    assert_eq!(upd_json["stored_new_envelopes"], 0);

    // User B enrolls a second device (`dev_b_laptop2`) in its own config_dir (independent
    // device-bound session) and runs `veil workspace add-device` (O(1), idempotent)!
    let dev2_config_dir = h.work_dir.path().join("cfg_owner_b_laptop2");
    fs::create_dir_all(&dev2_config_dir).unwrap();
    h.advance_totp_window();
    let mut dev2_login_in = ScriptedSecretInput::from_stdin_lines([
        "OwnerBPass!2026".to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &dev2_config_dir,
            &[
                "--json",
                "login",
                "--email",
                "owner_b@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut dev2_login_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let dev2_pass = "OwnerBDevice2Pass!2026";
    let mut dev2_in = ScriptedSecretInput::from_stdin_lines([
        dev2_pass.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &dev2_config_dir,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_b_laptop2",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut dev2_in,
        )
        .await
        .unwrap();

    h.advance_totp_window();
    let mut add_dev_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let add_dev_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "add-device",
                "--workspace-id",
                &workspace_id,
                "--device-id",
                &user_b.device_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_dev_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(add_dev_json["shared_envelopes"], 1);
    assert_eq!(add_dev_json["wrapped_device_ids"], json!(["dev_b_laptop2"]));
    assert_eq!(
        add_dev_json["already_wrapped_device_ids"],
        json!([user_b.device_id])
    );

    // Newly enrolled `dev_b_laptop2` immediately opens User A's updated v2 team-pool doc!
    h.advance_totp_window();
    let mut dev2_open_in = ScriptedSecretInput::from_stdin_lines([
        dev2_pass.to_owned(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let dev2_open = h
        .run_cli(
            &dev2_config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &team_res_ids[0],
                "--device-id",
                "dev_b_laptop2",
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut dev2_open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(dev2_open["plaintext_sha256"], sha256_hex(p_txt_v2));
    assert_eq!(dev2_open["key_version"], 2);

    // Zero-knowledge audit: zero plaintext filenames or payload fragments in Nextcloud sync root.
    assert_sync_root_zero_plaintext(
        h.sync_root.path(),
        &[
            "Engineering Team Pool",
            "Spec.txt",
            "Runbook.md",
            "BoardComp",
            "TEAM_POOL_SPEC_DOC",
            "RESTRICTED_BOARD_COMPENSATION",
        ],
    );
}

#[tokio::test]
async fn wkek_rotation_revocation_historical_continuity_and_eager_rotate_all() {
    let h = M5CliHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let user_b = h
        .enroll_user(
            "rot_owner_b",
            "rot_owner_b@veil.test",
            "RotOwnerB!2026",
            "dev_rot_b",
            "RotOwnerBKey!2026",
        )
        .await;
    let user_a = h
        .enroll_user(
            "rot_editor_a",
            "rot_editor_a@veil.test",
            "RotEditorA!2026",
            "dev_rot_a",
            "RotEditorAKey!2026",
        )
        .await;
    let user_c = h
        .enroll_user(
            "rot_editor_c",
            "rot_editor_c@veil.test",
            "RotEditorC!2026",
            "dev_rot_c",
            "RotEditorCKey!2026",
        )
        .await;

    // Owner B creates workspace & mounts.
    h.advance_totp_window();
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&user_b.totp_secret),
        user_b.passphrase.clone(),
    ]);
    let workspace_id = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Rotation Continuity WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_role(&mut admin, &workspace_id, &user_b.user_id, "owner")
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
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &workspace_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut m_in,
        )
        .await
        .unwrap();

    // Upload 2 team-pool docs (at WKEK v1) + 1 restricted doc.
    let pt_a = b"PRE_ROTATION_DOC_A_PAYLOAD";
    let pt_b = b"PRE_ROTATION_DOC_B_PAYLOAD";
    let pt_r = b"RESTRICTED_OWNER_ONLY_PAYLOAD";
    let f_a = h.write_fixture("doc_a.txt", pt_a);
    let f_b = h.write_fixture("doc_b.md", pt_b);
    let f_r = h.write_fixture("doc_r.txt", pt_r);

    let upload_doc = |file: &Path, vpath: &str, restricted: bool| {
        let h_ref = &h;
        let user_b_ref = &user_b;
        let ws = workspace_id.clone();
        let fp = file.to_path_buf();
        let vp = vpath.to_owned();
        async move {
            h_ref.advance_totp_window();
            let mut input = ScriptedSecretInput::from_stdin_lines([
                user_b_ref.passphrase.clone(),
                h_ref.generate_totp_code(&user_b_ref.totp_secret),
            ]);
            let fp_str = fp.display().to_string();
            let mut args = vec![
                "--json",
                "upload",
                "--workspace-id",
                &ws,
                "--input",
                &fp_str,
                "--virtual-path",
                &vp,
                "--passphrase-stdin",
                "--totp-stdin",
            ];
            if restricted {
                args.push("--restricted");
            }
            h_ref
                .run_cli(&user_b_ref.config_dir, &args, &mut input)
                .await
                .unwrap()
                .json()["resource_id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let res_a = upload_doc(&f_a, "/Docs/DocA.txt", false).await;
    let res_b = upload_doc(&f_b, "/Docs/DocB.md", false).await;
    let res_r = upload_doc(&f_r, "/Exec/Restricted.txt", true).await;

    // Onboard User A (Editor) and User C (Editor) via O(1) `workspace add-member`.
    for member in [&user_a, &user_c] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            user_b.passphrase.clone(),
            h.generate_totp_code(&user_b.totp_secret),
        ]);
        let _ = h
            .run_cli(
                &user_b.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &workspace_id,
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

    // Owner B revokes User A and rotates WKEK (v1 -> v2) in one atomic command!
    h.advance_totp_window();
    let mut rot_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let rot_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &workspace_id,
                "--remove-member",
                &user_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_json["previous_wk_version"], 1);
    assert_eq!(rot_json["new_wk_version"], 2);
    assert_eq!(rot_json["removed_members"], json!([user_a.user_id]));
    assert_eq!(rot_json["wrapped_devices"], 2); // Owner B + remaining Editor C only!

    // Revoked User A is IMMEDIATELY blocked (403) from `list` and `open`!
    h.advance_totp_window();
    let mut a_list_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let a_list_err = h
        .run_cli(
            &user_a.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut a_list_in,
        )
        .await
        .unwrap_err();
    assert_eq!(a_list_err.http_status(), Some(403));

    h.advance_totp_window();
    let mut a_open_in = ScriptedSecretInput::from_stdin_lines([
        user_a.passphrase.clone(),
        h.generate_totp_code(&user_a.totp_secret),
    ]);
    let a_open_err = h
        .run_cli(
            &user_a.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_a,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut a_open_in,
        )
        .await
        .unwrap_err();
    assert_eq!(a_open_err.http_status(), Some(403));

    // Remaining Editor C seamlessly reads BOTH pre-rotation (`wk_version = 1`) docs by walking
    // the encrypted historical WKEK chain (`v2 -> v1`) in pinned RAM!
    for (res_id, expected_pt) in [(&res_a, pt_a.as_slice()), (&res_b, pt_b.as_slice())] {
        h.advance_totp_window();
        let mut c_open_in = ScriptedSecretInput::from_stdin_lines([
            user_c.passphrase.clone(),
            h.generate_totp_code(&user_c.totp_secret),
        ]);
        let c_open = h
            .run_cli(
                &user_c.config_dir,
                &[
                    "--json",
                    "open",
                    "--workspace-id",
                    &workspace_id,
                    "--resource-id",
                    res_id,
                    "--inspect-only",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut c_open_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(c_open["wk_version"], 1);
        assert_eq!(c_open["plaintext_sha256"], sha256_hex(expected_pt));
    }

    // Editor C uploads a brand-new post-rotation doc -> wrapped directly at `wk_version = 2`!
    let pt_c = b"POST_ROTATION_DOC_C_AT_WK_V2";
    let f_c = h.write_fixture("doc_c.txt", pt_c);
    h.advance_totp_window();
    let mut c_up_in = ScriptedSecretInput::from_stdin_lines([
        user_c.passphrase.clone(),
        h.generate_totp_code(&user_c.totp_secret),
    ]);
    let c_up = h
        .run_cli(
            &user_c.config_dir,
            &[
                "--json",
                "upload",
                "--workspace-id",
                &workspace_id,
                "--input",
                f_c.to_str().unwrap(),
                "--virtual-path",
                "/Docs/DocC_v2.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut c_up_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(c_up["wrapping_mode"], "workspace_wrapped");
    assert_eq!(c_up["wk_version"], 2);
    let res_c = c_up["resource_id"].as_str().unwrap().to_owned();

    // Owner B runs eager `veil workspace rotate-all`:
    // rotates the 2 stale (`wk_version = 1`) docs, skips `doc_c` (already `wk_version = 2`),
    // and skips `res_r` (`--restricted`) cleanly!
    h.advance_totp_window();
    let mut rot_all_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let rot_all = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_all_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_all["wk_version"], 2);
    assert_eq!(rot_all["rotated_documents"], 2);
    assert_eq!(rot_all["skipped_already_current"], 1);
    assert_eq!(rot_all["skipped_restricted"], 1);

    // Editor C verifies all 3 team-pool docs are now at `wk_version = 2` and readable with intact plaintext!
    for (res_id, expected_pt, expected_kv) in [
        (&res_a, pt_a.as_slice(), 2u64),
        (&res_b, pt_b.as_slice(), 2u64),
        (&res_c, pt_c.as_slice(), 1u64),
    ] {
        h.advance_totp_window();
        let mut c_open_in = ScriptedSecretInput::from_stdin_lines([
            user_c.passphrase.clone(),
            h.generate_totp_code(&user_c.totp_secret),
        ]);
        let c_open = h
            .run_cli(
                &user_c.config_dir,
                &[
                    "--json",
                    "open",
                    "--workspace-id",
                    &workspace_id,
                    "--resource-id",
                    res_id,
                    "--inspect-only",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut c_open_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(c_open["wk_version"], 2);
        assert_eq!(c_open["key_version"], expected_kv);
        assert_eq!(c_open["plaintext_sha256"], sha256_hex(expected_pt));
    }

    // Restricted doc `res_r` remained isolated from Editor C!
    h.advance_totp_window();
    let mut c_restr_in = ScriptedSecretInput::from_stdin_lines([
        user_c.passphrase.clone(),
        h.generate_totp_code(&user_c.totp_secret),
    ]);
    let c_restr_err = h
        .run_cli(
            &user_c.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_r,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut c_restr_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(c_restr_err, CliError::CapabilityDenied(_)));

    // Second `rotate-all` without `--force` skips all 3; with `--force` rotates all 3!
    h.advance_totp_window();
    let mut noop_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let noop_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut noop_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(noop_json["rotated_documents"], 0);
    assert_eq!(noop_json["skipped_already_current"], 3);
    assert_eq!(noop_json["skipped_restricted"], 1);

    h.advance_totp_window();
    let mut force_in = ScriptedSecretInput::from_stdin_lines([
        user_b.passphrase.clone(),
        h.generate_totp_code(&user_b.totp_secret),
    ]);
    let force_json = h
        .run_cli(
            &user_b.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &workspace_id,
                "--force",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut force_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(force_json["rotated_documents"], 3);
    assert_eq!(force_json["skipped_already_current"], 0);
    assert_eq!(force_json["skipped_restricted"], 1);

    assert_sync_root_zero_plaintext(
        h.sync_root.path(),
        &[
            "Rotation Continuity WS",
            "DocA.txt",
            "DocB.md",
            "Restricted.txt",
            "PRE_ROTATION_DOC",
            "RESTRICTED_OWNER_ONLY",
        ],
    );
}

#[derive(Default)]
struct FaultHookState {
    deny_device_keys_403: std::sync::atomic::AtomicBool,
    share_manifest_override_code: std::sync::Mutex<Option<String>>,
    mutate_manifest_on_list_roles: std::sync::Mutex<Option<PathBuf>>,
    fail_nth_exchange_403: std::sync::Mutex<Option<(u32, String)>>,
}

impl M5CliHarness {
    async fn spawn_with_faults(faults: Arc<FaultHookState>) -> Self {
        use axum::body::Body;
        use axum::http::{Request, StatusCode as AxumStatus};
        use axum::middleware::{self, Next};
        use axum::response::{IntoResponse, Response};

        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "5b".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5b; 32]);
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

        let router = build_router(state).layer(middleware::from_fn(
            move |req: Request<Body>, next: Next| {
                let faults = Arc::clone(&faults);
                async move {
                    let path = req.uri().path().to_owned();
                    let method = req.method().clone();
                    if method == axum::http::Method::GET
                        && path.contains("/v1/users/")
                        && path.ends_with("/devices/public-keys")
                        && faults
                            .deny_device_keys_403
                            .load(std::sync::atomic::Ordering::SeqCst)
                    {
                        return (
                            AxumStatus::FORBIDDEN,
                            axum::Json(json!({
                                "error": {
                                    "code": "STEP_UP_REQUIRED",
                                    "message": "injected caller 403 step-up denial"
                                }
                            })),
                        )
                            .into_response();
                    }
                    if method == axum::http::Method::POST
                        && path.contains("/resources/res_workspace_manifest/share")
                    {
                        let override_code =
                            faults.share_manifest_override_code.lock().unwrap().clone();
                        if let Some(code) = override_code {
                            return (
                                AxumStatus::CONFLICT,
                                axum::Json(json!({
                                    "error": {
                                        "code": code,
                                        "message": "injected 409 conflict code"
                                    }
                                })),
                            )
                                .into_response();
                        }
                    }
                    if method == axum::http::Method::POST && path == "/v1/keys/exchange/session" {
                        let maybe_code = {
                            let mut guard = faults.fail_nth_exchange_403.lock().unwrap();
                            if let Some((remaining, code)) = guard.as_mut() {
                                if *remaining == 1 {
                                    let c = code.clone();
                                    *guard = None;
                                    Some(c)
                                } else {
                                    *remaining -= 1;
                                    None
                                }
                            } else {
                                None
                            }
                        };
                        if let Some(code) = maybe_code {
                            return (
                                AxumStatus::FORBIDDEN,
                                axum::Json(json!({
                                    "error": {
                                        "code": code,
                                        "message": "injected mid-batch caller 403 error"
                                    }
                                })),
                            )
                                .into_response();
                        }
                    }
                    if method == axum::http::Method::GET
                        && path.contains("/v1/policies/")
                        && path.ends_with("/roles")
                    {
                        let mutate_path =
                            faults.mutate_manifest_on_list_roles.lock().unwrap().take();
                        if let Some(blob_path) = mutate_path {
                            let mut bytes = fs::read(&blob_path).unwrap();
                            bytes.extend_from_slice(b"_CONCURRENT_WRITE_PADDING");
                            fs::write(&blob_path, bytes).unwrap();
                        }
                    }
                    let resp: Response = next.run(req).await;
                    resp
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

        Self {
            server_url: format!("http://{addr}"),
            clock,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    async fn refresh_admin_step_up(&self, admin: &mut AdminActor) {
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
    }
}

#[tokio::test]
async fn m5_followup_cli_403_fail_closed_409_codes_rotate_all_403_and_lost_update() {
    let faults = Arc::new(FaultHookState::default());
    let h = M5CliHarness::spawn_with_faults(Arc::clone(&faults)).await;
    let mut admin = h.bootstrap_admin().await;

    let owner = h
        .enroll_user(
            "owner_fx",
            "owner_fx@veil.test",
            "OwnerFxPass!2026",
            "dev_fx_owner",
            "OwnerFxKey!2026",
        )
        .await;
    let member_a = h
        .enroll_user(
            "member_a_fx",
            "member_a_fx@veil.test",
            "MemberAFxPass!2026",
            "dev_fx_member_a",
            "MemberAFxKey!2026",
        )
        .await;
    let member_c = h
        .enroll_user(
            "member_c_fx",
            "member_c_fx@veil.test",
            "MemberCFxPass!2026",
            "dev_fx_member_c",
            "MemberCFxKey!2026",
        )
        .await;

    // Owner creates and mounts workspace.
    h.advance_totp_window();
    let mut create_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let ws_json = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "M5 Followup Security WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let workspace_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    let workspace_dir = PathBuf::from(ws_json["workspace_dir"].as_str().unwrap());
    let manifest_blob_v1 = ws_json["manifest_blob_id"].as_str().unwrap().to_owned();
    h.assign_role(&mut admin, &workspace_id, &owner.user_id, "owner")
        .await;

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &workspace_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await
        .unwrap();

    // Onboard Member A and Member C (O(1)).
    for m in [&member_a, &member_c] {
        h.advance_totp_window();
        let mut add_in = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            h.generate_totp_code(&owner.totp_secret),
        ]);
        let _ = h
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &workspace_id,
                    "--user-id",
                    &m.user_id,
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

    // Upload 2 team-pool docs (`A_Forbidden.txt` sorted BEFORE `B_Allowed.txt`) + 1 restricted doc shared with Member C.
    let f_forbid = h.write_fixture("a_forbid.txt", b"FORBIDDEN_BY_ABAC_DOC");
    let f_allow = h.write_fixture("b_allow.txt", b"ALLOWED_TEAM_DOC");
    let f_restr = h.write_fixture("c_restr.txt", b"RESTRICTED_DOC_V1");
    let f_restr_v2 = h.write_fixture("c_restr_v2.txt", b"RESTRICTED_DOC_V2");

    let upload_one = |fp: &Path, vpath: &str, restricted: bool| {
        let h_ref = &h;
        let owner_ref = &owner;
        let ws = workspace_id.clone();
        let fp_s = fp.display().to_string();
        let vp = vpath.to_owned();
        async move {
            h_ref.advance_totp_window();
            let mut input = ScriptedSecretInput::from_stdin_lines([
                owner_ref.passphrase.clone(),
                h_ref.generate_totp_code(&owner_ref.totp_secret),
            ]);
            let mut args = vec![
                "--json",
                "upload",
                "--workspace-id",
                &ws,
                "--input",
                &fp_s,
                "--virtual-path",
                &vp,
                "--passphrase-stdin",
                "--totp-stdin",
            ];
            if restricted {
                args.push("--restricted");
            }
            h_ref
                .run_cli(&owner_ref.config_dir, &args, &mut input)
                .await
                .unwrap()
                .json()["resource_id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let res_forbid = upload_one(&f_forbid, "/Docs/A_Forbidden.txt", false).await;
    let res_allow = upload_one(&f_allow, "/Docs/B_Allowed.txt", false).await;
    let res_restr = upload_one(&f_restr, "/Docs/C_Restricted.txt", true).await;

    // Share restricted doc with Member C.
    h.advance_totp_window();
    let mut share_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr,
                "--recipient-user",
                &member_c.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await
        .unwrap();

    // [Item 2a] Inject HTTP 403 during collaborator key fetch -> `rotate-wkek` MUST fail closed!
    faults
        .deny_device_keys_403
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.advance_totp_window();
    let mut rot_403_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let rot_403_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_403_in,
        )
        .await
        .unwrap_err();
    assert_eq!(
        rot_403_err.http_status(),
        Some(403),
        "rotate-wkek MUST fail closed on 403 collaborator fetch, got {rot_403_err:?}"
    );

    // [Item 2b] Inject HTTP 403 during collaborator key fetch -> restricted `veil update` MUST fail closed!
    h.advance_totp_window();
    let mut upd_403_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let f_restr_v2_str = f_restr_v2.display().to_string();
    let upd_403_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr,
                "--input",
                &f_restr_v2_str,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upd_403_in,
        )
        .await
        .unwrap_err();
    assert_eq!(
        upd_403_err.http_status(),
        Some(403),
        "restricted veil update MUST fail closed on 403 collaborator fetch, got {upd_403_err:?}"
    );
    faults
        .deny_device_keys_403
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // [Item 5a] Inject non-ENVELOPE_VERSION_CONFLICT 409 codes -> add-member, add-device, and veil share MUST propagate error!
    for injected_code in [
        "RECIPIENT_NOT_IN_WORKSPACE",
        "KEY_VERSION_ROLLBACK",
        "DEVICE_KEY_REVOKED",
        "DEVICE_OWNERSHIP_MISMATCH",
    ] {
        *faults.share_manifest_override_code.lock().unwrap() = Some(injected_code.to_owned());

        h.advance_totp_window();
        let mut am_in = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            h.generate_totp_code(&owner.totp_secret),
        ]);
        let am_err = h
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-member",
                    "--workspace-id",
                    &workspace_id,
                    "--user-id",
                    &member_c.user_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut am_in,
            )
            .await
            .unwrap_err();
        assert_eq!(am_err.http_status(), Some(409));
        assert_eq!(am_err.server_code(), Some(injected_code));

        h.advance_totp_window();
        let mut add_dev_in = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            h.generate_totp_code(&owner.totp_secret),
        ]);
        let add_dev_err = h
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "add-device",
                    "--workspace-id",
                    &workspace_id,
                    "--user-id",
                    &member_c.user_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut add_dev_in,
            )
            .await
            .unwrap_err();
        assert_eq!(add_dev_err.http_status(), Some(409));
        assert_eq!(add_dev_err.server_code(), Some(injected_code));
    }
    // Also test `veil share` propagating RECIPIENT_NOT_IN_WORKSPACE on manifest sync for a fresh restricted doc.
    let f_restr2 = h.write_fixture("c_restr2.txt", b"RESTRICTED_DOC_SHARE_409");
    let res_restr2 = upload_one(&f_restr2, "/Docs/D_Restricted2.txt", true).await;
    *faults.share_manifest_override_code.lock().unwrap() =
        Some("RECIPIENT_NOT_IN_WORKSPACE".to_owned());
    h.advance_totp_window();
    let mut sh_err_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let sh_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr2,
                "--recipient-user",
                &member_c.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sh_err_in,
        )
        .await
        .unwrap_err();
    assert_eq!(sh_err.http_status(), Some(409));
    assert_eq!(sh_err.server_code(), Some("RECIPIENT_NOT_IN_WORKSPACE"));
    *faults.share_manifest_override_code.lock().unwrap() = None;

    // [Item 5b] Real server: re-adding an active member/device (`ENVELOPE_VERSION_CONFLICT`) is idempotent,
    // while revoking Member A's WKEK v1 envelope WITHOUT rotating WKEK and re-adding returns an actionable error
    // directing admin to run `veil workspace rotate-wkek`!
    h.advance_totp_window();
    let mut idem_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let idem_out = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &member_c.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut idem_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(idem_out["shared_envelopes"], 0);

    // Revoke Member A's role (which revokes Member A's WKEK v1 envelope) without rotating WKEK yet.
    h.advance_totp_window();
    h.refresh_admin_step_up(&mut admin).await;
    let revoke_a = h
        .http
        .delete(h.url(&format!(
            "/v1/policies/{workspace_id}/roles/{}",
            member_a.user_id
        )))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_a.status(), StatusCode::OK);

    // Re-adding Member A at the same wk_version=1 MUST fail with an actionable `rotate-wkek` error!
    h.advance_totp_window();
    let mut readd_revoked_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let readd_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &member_a.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut readd_revoked_in,
        )
        .await
        .unwrap_err();
    assert!(
        readd_err.to_string().contains("veil workspace rotate-wkek"),
        "expected actionable rotate-wkek error on revoked-at-version re-add, got: {readd_err}"
    );

    // Failed `add-member --role editor` MUST have rolled back the newly granted role so `member_a`
    // has NO active workspace role and STILL gets 403 on team-pool retrieval!
    h.refresh_admin_step_up(&mut admin).await;
    let roles_after_failed_add: Value = h
        .http
        .get(h.url(&format!("/v1/policies/{workspace_id}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let member_a_active_roles: Vec<&Value> = roles_after_failed_add["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["user_id"].as_str() == Some(member_a.user_id.as_str()) && r["revoked_at"].is_null()
        })
        .collect();
    assert_eq!(
        member_a_active_roles.len(),
        0,
        "failed add-member must roll back newly granted workspace role for member_a, found: {member_a_active_roles:?}"
    );

    h.advance_totp_window();
    let mut member_a_open_in = ScriptedSecretInput::from_stdin_lines([
        member_a.passphrase.clone(),
        h.generate_totp_code(&member_a.totp_secret),
    ]);
    let member_a_open_err = h
        .run_cli(
            &member_a.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_allow,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut member_a_open_in,
        )
        .await
        .unwrap_err();
    assert_eq!(
        member_a_open_err.http_status(),
        Some(403),
        "member_a must remain blocked (403) on team-pool retrieval after failed add-member rollback"
    );

    // Pre-existing restricted-doc guest preservation: grant `member_a` ONLY a resource-scoped
    // viewer role on `res_restr` + share the restricted doc DEK with them, then re-run failing
    // `add-member --role editor` (ENVELOPE_REVOKED_AT_VERSION). Workspace-only rollback MUST revoke
    // the newly granted workspace role while leaving `member_a`'s restricted-doc role and envelope intact!
    h.refresh_admin_step_up(&mut admin).await;
    let grant_restr_role = h
        .http
        .post(h.url(&format!("/v1/policies/{workspace_id}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "user_id": member_a.user_id,
            "role": "viewer",
            "resource_id": res_restr,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_restr_role.status(), StatusCode::CREATED);

    h.advance_totp_window();
    let mut share_restr_a_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let share_restr_a_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr,
                "--recipient-user",
                &member_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_restr_a_in,
        )
        .await
        .unwrap_err();
    // Server stores the restricted-doc per-device DEK envelope, then rejects manifest WKEK share
    // because `member_a` is a resource-only guest without a workspace-level role.
    assert_eq!(share_restr_a_err.http_status(), Some(409));
    assert_eq!(
        share_restr_a_err.server_code(),
        Some("RECIPIENT_NOT_IN_WORKSPACE")
    );

    // Confirm `member_a` can open `res_restr` as a restricted-document guest BEFORE failed add-member.
    h.advance_totp_window();
    let mut member_a_restr_before_in = ScriptedSecretInput::from_stdin_lines([
        member_a.passphrase.clone(),
        h.generate_totp_code(&member_a.totp_secret),
    ]);
    let member_a_restr_before = h
        .run_cli(
            &member_a.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut member_a_restr_before_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(
        member_a_restr_before["plaintext_sha256"],
        sha256_hex(b"RESTRICTED_DOC_V1")
    );

    h.advance_totp_window();
    let mut readd_guest_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let readd_guest_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &member_a.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut readd_guest_in,
        )
        .await
        .unwrap_err();
    assert!(
        readd_guest_err
            .to_string()
            .contains("veil workspace rotate-wkek"),
        "expected rotate-wkek error for restricted guest with revoked WKEK, got: {readd_guest_err}"
    );

    // Verify member_a has NO workspace-level role, STILL gets 403 on team-pool `res_allow`,
    // AND can STILL open their pre-existing restricted document `res_restr`!
    h.refresh_admin_step_up(&mut admin).await;
    let roles_after_guest_rollback: Value = h
        .http
        .get(h.url(&format!("/v1/policies/{workspace_id}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let member_a_ws_roles: Vec<&Value> = roles_after_guest_rollback["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["user_id"].as_str() == Some(member_a.user_id.as_str())
                && r["resource_id"].is_null()
                && r["revoked_at"].is_null()
        })
        .collect();
    assert_eq!(
        member_a_ws_roles.len(),
        0,
        "workspace-only rollback must remove newly granted workspace role for restricted guest"
    );

    h.advance_totp_window();
    let mut member_a_restr_open_in = ScriptedSecretInput::from_stdin_lines([
        member_a.passphrase.clone(),
        h.generate_totp_code(&member_a.totp_secret),
    ]);
    let member_a_restr_open = h
        .run_cli(
            &member_a.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_restr,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut member_a_restr_open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(
        member_a_restr_open["plaintext_sha256"],
        sha256_hex(b"RESTRICTED_DOC_V1"),
        "failed add-member rollback must preserve pre-existing restricted-doc guest access"
    );

    // Pre-existing workspace role preservation: `member_c` already holds workspace `editor`.
    // When `add-member --role viewer` fails downstream (injected 403 on device keys), `member_c`
    // MUST retain their exact pre-existing `editor` role (neither downgraded nor revoked).
    faults
        .deny_device_keys_403
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.advance_totp_window();
    let mut member_c_fail_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let member_c_fail_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &workspace_id,
                "--user-id",
                &member_c.user_id,
                "--role",
                "viewer",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut member_c_fail_in,
        )
        .await
        .unwrap_err();
    faults
        .deny_device_keys_403
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(member_c_fail_err.http_status(), Some(403));

    h.refresh_admin_step_up(&mut admin).await;
    let roles_after_member_c_fail: Value = h
        .http
        .get(h.url(&format!("/v1/policies/{workspace_id}/roles")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let preserved_ws_roles: Vec<&str> = roles_after_member_c_fail["roles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["user_id"].as_str() == Some(member_c.user_id.as_str())
                && r["resource_id"].is_null()
                && r["revoked_at"].is_null()
        })
        .filter_map(|r| r["role"].as_str())
        .collect();
    assert_eq!(
        preserved_ws_roles,
        vec!["editor"],
        "failed add-member must preserve pre-existing workspace role unchanged for member_c"
    );

    // [Item 7] Concurrent lost-update window in `rotate-wkek`: mutate old manifest blob on disk
    // while `rotate-wkek` is mid-flight -> MUST abort with StorageError::Conflict and leave wk_version=1!
    let old_manifest_disk_path = workspace_dir.join(&manifest_blob_v1);
    let orig_manifest_bytes = fs::read(&old_manifest_disk_path).unwrap();
    *faults.mutate_manifest_on_list_roles.lock().unwrap() = Some(old_manifest_disk_path.clone());

    h.advance_totp_window();
    let mut race_rot_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let race_rot_err = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut race_rot_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            race_rot_err,
            CliError::Storage(veil_storage::StorageError::Conflict { .. })
        ),
        "expected StorageError::Conflict on concurrent manifest write during rotate-wkek, got: {race_rot_err:?}"
    );
    // Restore clean manifest bytes on disk and now run `rotate-wkek` (v1 -> v2) cleanly!
    fs::write(&old_manifest_disk_path, orig_manifest_bytes).unwrap();
    h.advance_totp_window();
    let mut rot_ok_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let rot_ok_json = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &workspace_id,
                "--remove-member",
                &member_a.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_ok_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_ok_json["new_wk_version"], 2);

    // [Item 6] Add an explicit ABAC Deny rule on `/Docs/A_Forbidden.txt` (`res_forbid`, sorted BEFORE
    // `/Docs/B_Allowed.txt`) and verify `veil workspace rotate-all` records `skipped_forbidden: 1`
    // while still rotating `/Docs/B_Allowed.txt` to wk_version = 2!
    h.advance_totp_window();
    h.refresh_admin_step_up(&mut admin).await;
    let abac_deny = h
        .http
        .post(h.url(&format!("/v1/policies/{workspace_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "resource_id": res_forbid,
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "min_device_posture", "min_posture": "untrusted" },
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(abac_deny.status(), StatusCode::CREATED);

    h.advance_totp_window();
    let mut rot_all_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let rot_all_json = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-all",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot_all_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot_all_json["wk_version"], 2);
    assert_eq!(rot_all_json["skipped_forbidden"], 1);
    assert_eq!(rot_all_json["rotated_documents"], 1);
    assert_eq!(rot_all_json["skipped_restricted"], 2);

    // Verify `/Docs/B_Allowed.txt` (`res_allow`) was indeed rotated to wk_version=2, key_version=2!
    h.advance_totp_window();
    let mut open_allow_in = ScriptedSecretInput::from_stdin_lines([
        owner.passphrase.clone(),
        h.generate_totp_code(&owner.totp_secret),
    ]);
    let allow_open = h
        .run_cli(
            &owner.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &res_allow,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_allow_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(allow_open["wk_version"], 2);
    assert_eq!(allow_open["key_version"], 2);
    assert_eq!(
        allow_open["plaintext_sha256"],
        sha256_hex(b"ALLOWED_TEAM_DOC")
    );

    // [Review Major #1] Verify caller-wide 403 codes (`TOTP_STEP_UP_EXPIRED`, `ACCOUNT_REVOKED`)
    // arriving mid-batch during `rotate-all` FAIL CLOSED instead of being swallowed into `skipped_forbidden`!
    for fatal_code in ["TOTP_STEP_UP_EXPIRED", "ACCOUNT_REVOKED"] {
        // Call #1 is manifest exchange (succeeds); Call #2 is first document exchange (injects fatal 403).
        *faults.fail_nth_exchange_403.lock().unwrap() = Some((2, fatal_code.to_owned()));
        h.advance_totp_window();
        let mut fatal_in = ScriptedSecretInput::from_stdin_lines([
            owner.passphrase.clone(),
            h.generate_totp_code(&owner.totp_secret),
        ]);
        let fatal_err = h
            .run_cli(
                &owner.config_dir,
                &[
                    "--json",
                    "workspace",
                    "rotate-all",
                    "--workspace-id",
                    &workspace_id,
                    "--force",
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut fatal_in,
            )
            .await
            .unwrap_err();
        assert_eq!(fatal_err.http_status(), Some(403));
        assert_eq!(
            fatal_err.server_code(),
            Some(fatal_code),
            "rotate-all MUST fail closed on mid-batch {fatal_code}, got: {fatal_err:?}"
        );
    }
}
