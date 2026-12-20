//! Full three-tier end-to-end integration tests for Veil Phase 1 Story #12:
//! CLI (`veil-cli`) + Orchestration Server (`veil-server`) + Nextcloud blind storage (`veil-storage`).
//!
//! Proves:
//! 1. Alice registers, enrolls TOTP & X25519 device, creates workspace, encrypts & uploads a
//!    document -> Nextcloud sync directory contains zero plaintext filenames, extensions,
//!    temporary plaintext files, or payload bytes.
//! 2. Alice lists (VFS-safe manifest-only decrypt), opens/inspects in memory, and updates the
//!    document with key + nonce rotation (`key_version` advances, ciphertext changes, old blob
//!    replaced atomically with `WriteCondition::IfMatch`).
//! 3. Alice shares with Bob (`Viewer` / `ViewOnly`): Bob fetches policy-checked wrapped envelope,
//!    verifies Ed25519 `ViewOnly` capability claim, decrypts in memory, is blocked from `--output`
//!    export locally, and is explicitly denied (`403`) when attempting `update`.
//! 4. Admin revokes Bob's role AND tests explicit ABAC `Deny`: Bob's next `open` receives an
//!    explicit `403` policy denial from `veil-server` and obtains zero key material.
//! 5. Cross-workspace blob transplant on disk fails AEAD authentication on `open`.
//! 6. VFS dehydrated placeholders (`*.nextcloud`) and Nextcloud conflict copies are reported
//!    by `veil list` without hydrating placeholders.
//! 7. Expired server capability claims fail client-side offline Ed25519/expiry verification.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{TimeDelta, Utc};
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use veil_cli::{Cli, CliClock, CliError, ScriptedSecretInput, run_cli_with_io_and_clock};
use veil_crypto::{CryptoError, KdfParams};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, STEP_UP_HEADER,
    SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-e2e-bootstrap-secret-2026-test-only";

// ---------------------------------------------------------------------------
// Global Secret-Leakage Tracing Capture Layer
// ---------------------------------------------------------------------------

static CAPTURED_LOGS: OnceLock<Arc<Mutex<String>>> = OnceLock::new();

struct CaptureLayer {
    buf: Arc<Mutex<String>>,
}

struct FieldRecorder(String);

impl tracing::field::Visit for FieldRecorder {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        let _ = write!(self.0, " {}={value}", field.name());
    }
}

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut rec = FieldRecorder(String::new());
        event.record(&mut rec);
        if let Ok(mut guard) = self.buf.lock() {
            let _ = writeln!(guard, "{}{}", event.metadata().target(), rec.0);
        }
    }
}

fn captured_log_buffer() -> Arc<Mutex<String>> {
    CAPTURED_LOGS
        .get_or_init(|| {
            let buf = Arc::new(Mutex::new(String::new()));
            let subscriber = tracing_subscriber::registry().with(CaptureLayer {
                buf: Arc::clone(&buf),
            });
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        })
        .clone()
}

fn log_snapshot() -> String {
    captured_log_buffer()
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Three-Tier Test Harness (Axum veil-server + NextcloudSyncBackend TempDir)
// ---------------------------------------------------------------------------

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

struct E2eHarness {
    server_url: String,
    clock: Arc<TestClock>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl E2eHarness {
    async fn spawn() -> Self {
        let _ = captured_log_buffer();

        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| "3c".repeat(32))
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x3c; 32]);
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

    fn sync_root_path(&self) -> &Path {
        self.sync_root.path()
    }

    fn veil_sync_dir(&self) -> PathBuf {
        self.sync_root.path().join("Veil")
    }

    fn cli_clock(&self) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now())
    }

    fn generate_totp_code(&self, secret_base32: &str) -> String {
        let secret = Secret::Encoded(secret_base32.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret,
            Some("Veil".to_owned()),
            "e2e".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        self.run_cli_with_clock(config_dir, self.cli_clock(), subargs, input)
            .await
    }

    async fn run_cli_with_clock(
        &self,
        config_dir: &Path,
        clock: CliClock,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut full_args = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--sync-root".to_owned(),
            self.sync_root.path().display().to_string(),
        ];
        full_args.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::try_parse_from(full_args).unwrap();
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();

        run_cli_with_io_and_clock(
            cli,
            fast_kdf,
            clock,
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
        let email = "admin@veil.test";
        let password = "AdminBootstrapPassword!99";
        let boot_resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({ "username": email, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(boot_resp.status(), StatusCode::CREATED);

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
        let access_token = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": password }))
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

    async fn refresh_admin_step_up(&self, admin: &mut AdminActor) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&admin.totp_secret);
        let resp = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        body["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);
    }

    async fn admin_assign_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        user_id: &str,
        role: &str,
    ) {
        self.refresh_admin_step_up(admin).await;
        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({ "user_id": user_id, "role": role }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn admin_revoke_role(&self, admin: &mut AdminActor, workspace_id: &str, user_id: &str) {
        self.refresh_admin_step_up(admin).await;
        let resp = self
            .http
            .delete(self.url(&format!("/v1/policies/{workspace_id}/roles/{user_id}")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    async fn admin_add_abac_deny_rule(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        description: &str,
    ) {
        self.refresh_admin_step_up(admin).await;
        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/rules")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "effect": "deny",
                "priority": 100,
                "description": description,
                "condition": {
                    "type": "action_in",
                    "actions": ["key_unwrap_read", "key_unwrap_edit"]
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn provision_cli_user(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
    ) -> EnrolledUser {
        let config_dir = self.work_dir.path().join(format!("cfg-{label}"));

        // 1. Register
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

        // 2. Login
        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        self.run_cli(
            &config_dir,
            &["--json", "login", "--email", email, "--password-stdin"],
            &mut login_in,
        )
        .await
        .unwrap();

        // 3. TOTP enroll + confirm
        let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
        let totp_out = self
            .run_cli(
                &config_dir,
                &["--json", "totp", "enroll", "--password-stdin"],
                &mut enroll_in,
            )
            .await
            .unwrap();
        let totp_secret = totp_out.json()["secret_base32"]
            .as_str()
            .unwrap()
            .to_owned();

        let confirm_code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([confirm_code]);
        self.run_cli(
            &config_dir,
            &["--json", "totp", "confirm", "--code-stdin"],
            &mut confirm_in,
        )
        .await
        .unwrap();

        // 4. Device X25519 enrollment
        self.advance_totp_window();
        let enroll_code = self.generate_totp_code(&totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase, &enroll_code]);
        self.run_cli(
            &config_dir,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                device_id,
                "--label",
                label,
                "--passphrase-stdin",
                "--totp-stdin",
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
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn assert_sync_root_zero_plaintext(sync_root: &Path, forbidden_strings: &[&str]) {
    let mut files = Vec::new();
    walk_files(sync_root, &mut files);
    assert!(
        !files.is_empty(),
        "expected encrypted opaque blobs inside sync root"
    );

    for path in &files {
        let rel = path.strip_prefix(sync_root).unwrap().to_string_lossy();
        let file_name = path.file_name().unwrap().to_string_lossy();

        // No temporary staging or plaintext files may remain on disk.
        assert!(
            !file_name.starts_with(".veil-tmp-"),
            "unexpected leftover staging file in sync dir: {rel}"
        );
        assert!(
            file_name.starts_with("blob_"),
            "all files in Nextcloud Veil sync dir must be opaque `blob_*` IDs, found: {rel}"
        );
        assert!(
            !file_name.contains('.'),
            "opaque blob filename must not leak file extensions: {rel}"
        );

        let bytes = fs::read(path).unwrap();
        for forbidden in forbidden_strings {
            assert!(
                !rel.to_ascii_lowercase()
                    .contains(&forbidden.to_ascii_lowercase()),
                "sync path `{rel}` leaked plaintext token `{forbidden}`"
            );
            assert!(
                !contains_subsequence(&bytes, forbidden.as_bytes()),
                "ciphertext file `{rel}` leaked plaintext bytes `{forbidden}`"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: Full Three-Tier Lifecycle (Alice Owner + Bob Viewer + Revocation + ABAC Deny)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_three_tier_alice_bob_lifecycle_rotation_sharing_and_revocation() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice_pw = "AliceAccountPassword!2026";
    let alice_passphrase = "AliceKeystorePassphrase!2026";
    let bob_pw = "BobAccountPassword!2026";
    let bob_passphrase = "BobKeystorePassphrase!2026";

    // 1. Alice & Bob register, enroll TOTP MFA, and enroll X25519 device keypairs.
    let alice = harness
        .provision_cli_user(
            "alice",
            "alice@veil.test",
            alice_pw,
            "dev_alice_01",
            alice_passphrase,
        )
        .await;
    let bob = harness
        .provision_cli_user("bob", "bob@veil.test", bob_pw, "dev_bob_01", bob_passphrase)
        .await;

    // Alice creates an opaque workspace (with confidential display name).
    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut ws_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let ws_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Board_MA_Acquisition_2026",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut ws_in,
        )
        .await
        .unwrap();
    let ws_json = ws_out.json();
    let workspace_id = ws_json["workspace_id"].as_str().unwrap().to_owned();
    assert!(workspace_id.starts_with("ws_"));
    assert_eq!(ws_json["server_synced"], false);

    // Admin assigns Alice as Owner on the workspace, and Alice mounts (publishing pending WKEK).
    harness
        .admin_assign_role(&mut admin, &workspace_id, &alice.user_id, "owner")
        .await;

    harness.advance_totp_window();
    let mount_code = harness.generate_totp_code(&alice.totp_secret);
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([mount_code, alice.passphrase.clone()]);
    let mount_out = harness
        .run_cli(
            &alice.config_dir,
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

    // Write local plaintext v1 document outside the sync root.
    let plaintext_v1 = b"STRICTLY CONFIDENTIAL: ACQUISITION OFFER $2.5B USD FOR PROJECT APOLLO V1";
    let input_v1 = harness
        .work_dir
        .path()
        .join("Q4_Acquisition_Term_Sheet.docx");
    fs::write(&input_v1, plaintext_v1).unwrap();

    // Alice encrypts & uploads the document.
    harness.advance_totp_window();
    let enc_code = harness.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &enc_code]);
    let enc_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &workspace_id,
                "--input",
                input_v1.to_str().unwrap(),
                "--virtual-path",
                "/Board/2026/Q4_Acquisition_Term_Sheet.docx",
                "--cipher",
                "aes256gcm",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap();
    let enc_json = enc_out.json();
    let resource_id = enc_json["resource_id"].as_str().unwrap().to_owned();
    let opaque_blob_id = enc_json["opaque_blob_id"].as_str().unwrap().to_owned();
    assert_eq!(enc_json["key_version"], 1);
    assert_eq!(enc_json["cipher_suite"], "aes-256-gcm");
    assert_eq!(enc_json["stored_envelopes"], 1);
    assert_eq!(enc_json["wrapping_mode"], "restricted_device_envelopes");
    assert_eq!(enc_json["manifest_revision"], 2);

    // Zero-knowledge assertion: Nextcloud sync dir has ZERO plaintext filenames, extensions, or payload bytes.
    assert_sync_root_zero_plaintext(
        harness.sync_root_path(),
        &[
            "Board_MA_Acquisition_2026",
            "Q4_Acquisition_Term_Sheet",
            ".docx",
            "Board",
            "ACQUISITION OFFER",
            "PROJECT APOLLO",
            "$2.5B",
            "manifest",
        ],
    );

    let blob_disk_path = harness
        .veil_sync_dir()
        .join(&workspace_id)
        .join(&opaque_blob_id);
    let ciphertext_v1 = fs::read(&blob_disk_path).unwrap();
    assert!(ciphertext_v1.len() > 32);

    // 2. Alice lists workspace (VFS-safe manifest-only decrypt).
    harness.advance_totp_window();
    let list_code = harness.generate_totp_code(&alice.totp_secret);
    let mut list_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &list_code]);
    let list_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut list_in,
        )
        .await
        .unwrap();
    let list_json = list_out.json();
    assert_eq!(list_json["display_name"], "Board_MA_Acquisition_2026");
    assert_eq!(list_json["manifest_revision"], 2);
    assert_eq!(list_json["access_mode"], "editable");
    let entries = list_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["virtual_path"],
        "/Board/2026/Q4_Acquisition_Term_Sheet.docx"
    );
    assert_eq!(entries[0]["resource_id"], resource_id);
    assert_eq!(entries[0]["opaque_blob_id"], opaque_blob_id);
    assert_eq!(entries[0]["hydration"], "hydrated");
    assert_eq!(entries[0]["sync_status"], "synced");

    // Alice opens/inspects strictly in memory (verifies Ed25519 SignedCapabilityClaim).
    harness.advance_totp_window();
    let open_code = harness.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &open_code]);
    let open_v1 = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap();
    let open_v1_json = open_v1.json();
    assert_eq!(open_v1_json["access_mode"], "editable");
    assert_eq!(open_v1_json["key_version"], 1);
    assert_eq!(open_v1_json["document_version"], 1);
    assert_eq!(open_v1_json["plaintext_bytes"], plaintext_v1.len());
    assert_eq!(open_v1_json["plaintext_sha256"], sha256_hex(plaintext_v1));
    assert_eq!(
        open_v1_json["original_filename"],
        "Q4_Acquisition_Term_Sheet.docx"
    );

    // Alice cannot write --output inside the Nextcloud sync directory.
    let forbidden_out = harness.veil_sync_dir().join("leaked.docx");
    let mut dummy_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let inside_sync_err = harness
        .run_cli(
            &alice.config_dir,
            &[
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--output",
                forbidden_out.to_str().unwrap(),
            ],
            &mut dummy_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(inside_sync_err, CliError::InvalidInput(_)));
    assert!(!forbidden_out.exists());

    // Alice updates the document with rotated DEK + fresh CSPRNG nonces (v1 -> v2, ChaCha20-Poly1305).
    let plaintext_v2 = b"UPDATED BOARD COUNTEROFFER: $3.1B USD CLOSING Q1 2027 REVISION TWO";
    let input_v2 = harness.work_dir.path().join("Q4_Term_Sheet_v2.docx");
    fs::write(&input_v2, plaintext_v2).unwrap();

    harness.advance_totp_window();
    let upd_code = harness.generate_totp_code(&alice.totp_secret);
    let mut upd_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &upd_code]);
    let upd_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--input",
                input_v2.to_str().unwrap(),
                "--cipher",
                "chacha20poly1305",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upd_in,
        )
        .await
        .unwrap();
    let upd_json = upd_out.json();
    assert_eq!(upd_json["previous_key_version"], 1);
    assert_eq!(upd_json["new_key_version"], 2);
    assert_eq!(upd_json["cipher_suite"], "chacha20-poly1305");
    assert_eq!(upd_json["revoked_previous_envelopes"], 1);
    assert_eq!(upd_json["stored_new_envelopes"], 1);
    assert_eq!(upd_json["previous_opaque_blob_id"], opaque_blob_id);
    let opaque_blob_id_v2 = upd_json["opaque_blob_id"].as_str().unwrap().to_owned();
    assert_ne!(
        opaque_blob_id_v2, opaque_blob_id,
        "crash-safe update must allocate a fresh opaque blob ID prior to server rotation"
    );

    // Verify old v1 blob was removed ONLY after commit and new v2 blob contains distinct ciphertext.
    assert!(!blob_disk_path.exists());
    let blob_disk_path_v2 = harness
        .veil_sync_dir()
        .join(&workspace_id)
        .join(&opaque_blob_id_v2);
    let ciphertext_v2 = fs::read(&blob_disk_path_v2).unwrap();
    assert_ne!(ciphertext_v1, ciphertext_v2);
    assert_sync_root_zero_plaintext(
        harness.sync_root_path(),
        &[
            "Board_MA_Acquisition_2026",
            "Q4_Acquisition_Term_Sheet",
            "COUNTEROFFER",
            "$3.1B",
            "REVISION TWO",
            ".docx",
        ],
    );

    // Alice opens v2 in memory & exports to an allowed path outside sync root.
    let exported_v2 = harness.work_dir.path().join("alice_export_v2.bin");
    harness.advance_totp_window();
    let export_totp = harness.generate_totp_code(&alice.totp_secret);
    let mut export_input = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &export_totp]);
    let open_v2 = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--output",
                exported_v2.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut export_input,
        )
        .await
        .unwrap();
    let open_v2_json = open_v2.json();
    assert_eq!(open_v2_json["key_version"], 2);
    assert_eq!(open_v2_json["document_version"], 2);
    assert_eq!(open_v2_json["cipher_suite"], "chacha20-poly1305");
    assert_eq!(open_v2_json["plaintext_sha256"], sha256_hex(plaintext_v2));
    assert_eq!(fs::read(&exported_v2).unwrap(), plaintext_v2);

    // 3. Admin grants Bob Viewer role; Alice shares document (+ manifest) with Bob client-side.
    harness
        .admin_assign_role(&mut admin, &workspace_id, &bob.user_id, "viewer")
        .await;

    harness.advance_totp_window();
    let share_code = harness.generate_totp_code(&alice.totp_secret);
    let mut share_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &share_code]);
    let share_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "share",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--recipient-user",
                &bob.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut share_in,
        )
        .await
        .unwrap();
    let share_json = share_out.json();
    assert_eq!(share_json["key_version"], 2);
    assert_eq!(share_json["shared_envelopes"], 1);
    assert_eq!(share_json["manifest_shared"], true);
    assert_eq!(share_json["recipient_device_ids"], json!([bob.device_id]));

    // Bob mounts workspace, lists entries, and opens/inspects strictly in memory with ViewOnly claim.
    let mut bob_mount_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    harness
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &workspace_id,
            ],
            &mut bob_mount_in,
        )
        .await
        .unwrap();

    harness.advance_totp_window();
    let bob_list_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_list_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_list_code]);
    let bob_list = harness
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_list_in,
        )
        .await
        .unwrap();
    assert_eq!(bob_list.json()["access_mode"], "view_only");
    assert_eq!(bob_list.json()["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        bob_list.json()["entries"][0]["opaque_blob_id"],
        opaque_blob_id_v2
    );

    harness.advance_totp_window();
    let bob_open_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_open_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_open_code]);
    let bob_open = harness
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_open_in,
        )
        .await
        .unwrap();
    let bob_open_json = bob_open.json();
    assert_eq!(bob_open_json["access_mode"], "view_only");
    assert_eq!(bob_open_json["key_version"], 2);
    assert_eq!(bob_open_json["plaintext_sha256"], sha256_hex(plaintext_v2));

    // Collaborator preservation check: Alice updates (v2 -> v3) WITHOUT passing --recipient-user;
    // Bob must automatically receive a v3 envelope and remain able to open the rotated revision.
    let plaintext_v3 = b"REVISION THREE: COLLABORATOR PRESERVATION VERIFIED $3.25B";
    let input_v3 = harness.work_dir.path().join("Q4_Term_Sheet_v3.docx");
    fs::write(&input_v3, plaintext_v3).unwrap();

    harness.advance_totp_window();
    let rot3_code = harness.generate_totp_code(&alice.totp_secret);
    let mut rot3_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &rot3_code]);
    let rot3_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--input",
                input_v3.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot3_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot3_out["previous_key_version"], 2);
    assert_eq!(rot3_out["new_key_version"], 3);
    assert_eq!(
        rot3_out["stored_new_envelopes"], 2,
        "v3 rotation must wrap for both Alice and previously shared collaborator Bob"
    );
    let opaque_blob_id_v3 = rot3_out["opaque_blob_id"].as_str().unwrap().to_owned();
    let blob_disk_path_v3 = harness
        .veil_sync_dir()
        .join(&workspace_id)
        .join(&opaque_blob_id_v3);
    let ciphertext_v3 = fs::read(&blob_disk_path_v3).unwrap();

    harness.advance_totp_window();
    let bob_v3_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_v3_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_v3_code]);
    let bob_v3_open = harness
        .run_cli(
            &bob.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_v3_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(bob_v3_open["access_mode"], "view_only");
    assert_eq!(bob_v3_open["key_version"], 3);
    assert_eq!(bob_v3_open["plaintext_sha256"], sha256_hex(plaintext_v3));

    // Bob attempting `--output` under verified ViewOnly capability MUST be blocked locally.
    let bob_export_path = harness.work_dir.path().join("bob_forbidden_export.bin");
    harness.advance_totp_window();
    let bob_exp_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_exp_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_exp_code]);
    let bob_export_err = harness
        .run_cli(
            &bob.config_dir,
            &[
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--output",
                bob_export_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_exp_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(bob_export_err, CliError::CapabilityDenied(_)));
    assert!(!bob_export_path.exists());

    // Bob (Viewer / ViewOnly) attempting `veil update` MUST be explicitly denied (403) by veil-server.
    let bob_tamper = harness.work_dir.path().join("bob_unauthorized_edit.txt");
    fs::write(&bob_tamper, b"UNAUTHORIZED EDIT BY VIEWER").unwrap();
    harness.advance_totp_window();
    let bob_upd_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_upd_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_upd_code]);
    let bob_update_err = harness
        .run_cli(
            &bob.config_dir,
            &[
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--input",
                bob_tamper.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_upd_in,
        )
        .await
        .unwrap_err();
    assert_eq!(bob_update_err.http_status(), Some(403));
    assert_eq!(bob_update_err.server_code(), Some("ROLE_INSUFFICIENT"));
    assert_eq!(
        fs::read(&blob_disk_path_v3).unwrap(),
        ciphertext_v3,
        "denied update must never mutate on-disk ciphertext"
    );

    // 4a. Admin revokes Bob's workspace role -> Bob's next `open` receives explicit 403 & zero keys,
    // and Alice's subsequent rotation (v3 -> v4) automatically prunes revoked Bob.
    harness
        .admin_revoke_role(&mut admin, &workspace_id, &bob.user_id)
        .await;

    harness.advance_totp_window();
    let bob_revoked_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_revoked_in =
        ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_revoked_code]);
    let bob_revoked_err = harness
        .run_cli(
            &bob.config_dir,
            &[
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_revoked_in,
        )
        .await
        .unwrap_err();
    assert_eq!(bob_revoked_err.http_status(), Some(403));
    assert_eq!(bob_revoked_err.server_code(), Some("NO_ROLE_ASSIGNMENT"));

    // Revoking Bob marks the workspace WKEK epoch stale; Alice rotates WKEK before writing the manifest.
    harness.advance_totp_window();
    let wkek_rot_code = harness.generate_totp_code(&alice.totp_secret);
    let mut wkek_rot_in =
        ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &wkek_rot_code]);
    let wkek_rot_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "rotate-wkek",
                "--workspace-id",
                &workspace_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut wkek_rot_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(wkek_rot_out["new_wk_version"], 2);

    let plaintext_v4 = b"REVISION FOUR: REVOKED COLLABORATOR PRUNED AUTOMATICALLY";
    let input_v4 = harness.work_dir.path().join("Q4_Term_Sheet_v4.docx");
    fs::write(&input_v4, plaintext_v4).unwrap();
    harness.advance_totp_window();
    let rot4_code = harness.generate_totp_code(&alice.totp_secret);
    let mut rot4_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &rot4_code]);
    let rot4_out = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "update",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--input",
                input_v4.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut rot4_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(rot4_out["new_key_version"], 4);
    assert_eq!(
        rot4_out["stored_new_envelopes"], 1,
        "revoked collaborator Bob must be pruned automatically during rotation"
    );

    // 4b. Re-assign Viewer role + add explicit ABAC Deny rule -> Bob receives 403 EXPLICIT_ABAC_DENY.
    harness
        .admin_assign_role(&mut admin, &workspace_id, &bob.user_id, "viewer")
        .await;
    harness
        .admin_add_abac_deny_rule(&mut admin, &workspace_id, "Emergency lockdown")
        .await;

    harness.advance_totp_window();
    let bob_abac_code = harness.generate_totp_code(&bob.totp_secret);
    let mut bob_abac_in = ScriptedSecretInput::from_stdin_lines([&bob.passphrase, &bob_abac_code]);
    let bob_abac_err = harness
        .run_cli(
            &bob.config_dir,
            &[
                "open",
                "--workspace-id",
                &workspace_id,
                "--resource-id",
                &resource_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bob_abac_in,
        )
        .await
        .unwrap_err();
    assert_eq!(bob_abac_err.http_status(), Some(403));
    assert_eq!(bob_abac_err.server_code(), Some("EXPLICIT_ABAC_DENY"));

    // Verify captured tracing logs leaked zero secrets, plaintext filenames, or document contents.
    let logs = log_snapshot();
    for secret in [
        alice_pw,
        alice_passphrase,
        bob_pw,
        bob_passphrase,
        alice.totp_secret.as_str(),
        bob.totp_secret.as_str(),
        "Board_MA_Acquisition_2026",
        "Q4_Acquisition_Term_Sheet",
        "ACQUISITION OFFER",
        "COUNTEROFFER",
    ] {
        assert!(
            !logs.contains(secret),
            "tracing log leaked sensitive value `{secret}`"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: Cross-Workspace Blob Transplant Fails AEAD Authentication on `open`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cross_workspace_blob_transplant_on_disk_fails_aead_authentication() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice = harness
        .provision_cli_user(
            "alice_xws",
            "alice_xws@veil.test",
            "AliceXwsPassword!2026",
            "dev_alice_xws",
            "AliceXwsPassphrase!2026",
        )
        .await;

    // Create Workspace A and Workspace B.
    let mut ws_ids = Vec::new();
    for name in ["Workspace_Alpha", "Workspace_Beta"] {
        harness.advance_totp_window();
        let code = harness.generate_totp_code(&alice.totp_secret);
        let mut inp = ScriptedSecretInput::from_stdin_lines([code, alice.passphrase.clone()]);
        let out = harness
            .run_cli(
                &alice.config_dir,
                &[
                    "--json",
                    "workspace",
                    "create",
                    "--name",
                    name,
                    "--totp-stdin",
                    "--passphrase-stdin",
                ],
                &mut inp,
            )
            .await
            .unwrap();
        let ws_id = out.json()["workspace_id"].as_str().unwrap().to_owned();
        harness
            .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
            .await;
        ws_ids.push(ws_id);
    }
    let ws_a = &ws_ids[0];
    let ws_b = &ws_ids[1];

    // Encrypt Document A in Workspace A and Document B in Workspace B.
    let file_a = harness.work_dir.path().join("doc_a.txt");
    let file_b = harness.work_dir.path().join("doc_b.txt");
    fs::write(&file_a, b"ALPHA_SECRET_PAYLOAD_111").unwrap();
    fs::write(&file_b, b"BETA_SECRET_PAYLOAD_222").unwrap();

    harness.advance_totp_window();
    let code_a = harness.generate_totp_code(&alice.totp_secret);
    let mut in_a = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &code_a]);
    let enc_a = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                ws_a,
                "--input",
                file_a.to_str().unwrap(),
                "--virtual-path",
                "/Alpha/doc_a.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_a,
        )
        .await
        .unwrap()
        .json();
    let blob_a = enc_a["opaque_blob_id"].as_str().unwrap();

    harness.advance_totp_window();
    let code_b = harness.generate_totp_code(&alice.totp_secret);
    let mut in_b = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &code_b]);
    let enc_b = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                ws_b,
                "--input",
                file_b.to_str().unwrap(),
                "--virtual-path",
                "/Beta/doc_b.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut in_b,
        )
        .await
        .unwrap()
        .json();
    let res_b = enc_b["resource_id"].as_str().unwrap();
    let blob_b = enc_b["opaque_blob_id"].as_str().unwrap();

    // Attacker transplants Workspace A's ciphertext blob into Workspace B's blob slot on disk.
    let path_a = harness.veil_sync_dir().join(ws_a).join(blob_a);
    let path_b = harness.veil_sync_dir().join(ws_b).join(blob_b);
    fs::copy(&path_a, &path_b).unwrap();

    // Opening Document B MUST fail AEAD authentication (zero plaintext released).
    harness.advance_totp_window();
    let open_code = harness.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &open_code]);
    let err = harness
        .run_cli(
            &alice.config_dir,
            &[
                "open",
                "--workspace-id",
                ws_b,
                "--resource-id",
                res_b,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CliError::Crypto(CryptoError::AuthenticationFailed)),
        "expected AEAD AuthenticationFailed on cross-workspace blob transplant, got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 3: VFS-Safe Listing Preserves Dehydrated Placeholders & Surfaces Conflicts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_reports_vfs_dehydrated_placeholders_and_conflicts_without_hydrating() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice = harness
        .provision_cli_user(
            "alice_vfs",
            "alice_vfs@veil.test",
            "AliceVfsPassword!2026",
            "dev_alice_vfs",
            "AliceVfsPassphrase!2026",
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut create_input =
        ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let ws_id = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "VFS_Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_input,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    harness
        .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    let sample = harness.work_dir.path().join("report.pdf");
    fs::write(&sample, b"PDF_BINARY_CONTENT_PLACEHOLDER_TEST").unwrap();

    harness.advance_totp_window();
    let enc_code = harness.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &enc_code]);
    let enc = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                sample.to_str().unwrap(),
                "--virtual-path",
                "/Reports/annual_report.pdf",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let blob_id = enc["opaque_blob_id"].as_str().unwrap();

    // Replace hydrated blob on disk with a Nextcloud VFS suffix placeholder (`*.nextcloud`)
    // AND materialize a Nextcloud conflict sibling (`*_conflict-*`).
    let ws_dir = harness.veil_sync_dir().join(&ws_id);
    let hydrated_path = ws_dir.join(blob_id);
    let placeholder_path = ws_dir.join(format!("{blob_id}.nextcloud"));
    let conflict_name = format!("{blob_id}_conflict-20261203-180000");
    let conflict_path = ws_dir.join(&conflict_name);
    fs::remove_file(&hydrated_path).unwrap();
    fs::write(&placeholder_path, b"dehydrated-stub").unwrap();
    fs::write(&conflict_path, b"conflict-ciphertext-copy").unwrap();

    harness.advance_totp_window();
    let list_code = harness.generate_totp_code(&alice.totp_secret);
    let mut list_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &list_code]);
    let list_json = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut list_in,
        )
        .await
        .unwrap()
        .json();

    let entries = list_json["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["virtual_path"], "/Reports/annual_report.pdf");
    assert_eq!(entries[0]["hydration"], "dehydrated_placeholder");
    assert_eq!(entries[0]["sync_status"], "conflict");
    assert_eq!(entries[0]["conflict_blobs"], json!([conflict_name]));

    // Placeholder must NOT have been hydrated or replaced by `veil list`.
    assert!(placeholder_path.exists());
    assert!(!hydrated_path.exists());
}

// ---------------------------------------------------------------------------
// Test 4: Expired Ed25519 Capability Claim Fails Offline Verification on `open`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn open_rejects_expired_capability_claim_offline() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice = harness
        .provision_cli_user(
            "alice_exp",
            "alice_exp@veil.test",
            "AliceExpPassword!2026",
            "dev_alice_exp",
            "AliceExpPassphrase!2026",
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut create_input =
        ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let ws_id = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Expiry_Test_WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_input,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    harness
        .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    let sample = harness.work_dir.path().join("expiry_doc.txt");
    fs::write(&sample, b"EXPIRY_CHECK_DOCUMENT").unwrap();

    harness.advance_totp_window();
    let enc_code = harness.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &enc_code]);
    let res_id = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                sample.to_str().unwrap(),
                "--virtual-path",
                "/Expiry/doc.txt",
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

    // Run `veil open` with a client clock 10 minutes ahead of server clock (> 120s claim TTL)
    // so the server's freshly signed capability claim is already expired according to the client.
    harness.advance_totp_window();
    let open_code = harness.generate_totp_code(&alice.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &open_code]);
    let future_time = harness.clock.now() + TimeDelta::minutes(10);
    let future_clock: CliClock = Arc::new(move || future_time);

    let err = harness
        .run_cli_with_clock(
            &alice.config_dir,
            future_clock,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, CliError::CapabilityDenied(ref msg) if msg.contains("expired")),
        "expected CapabilityDenied(expired), got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 5: Capability Key TOFU Pinning & Unexpected Substitution Rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capability_key_tofu_pinning_rejects_unexpected_server_key_substitution() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice = harness
        .provision_cli_user(
            "alice_pin",
            "alice_pin@veil.test",
            "AlicePinPassword!2026",
            "dev_alice_pin",
            "AlicePinPassphrase!2026",
        )
        .await;

    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut create_input =
        ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let ws_id = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "Pin_Test_WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_input,
        )
        .await
        .unwrap()
        .json()["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    harness
        .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    let sample = harness.work_dir.path().join("pin_doc.txt");
    fs::write(&sample, b"PINNED_KEY_DOCUMENT").unwrap();

    // First encrypt triggers TOFU pinning of the server Ed25519 verifying key.
    harness.advance_totp_window();
    let enc_code = harness.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &enc_code]);
    let res_id = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                sample.to_str().unwrap(),
                "--virtual-path",
                "/Pin/doc.txt",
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

    let pins_path = alice.config_dir.join(veil_cli::CAPABILITY_PINS_FILENAME);
    assert!(
        pins_path.exists(),
        "expected TOFU capability_pins.json to be created on first retrieval"
    );

    // Mismatched explicit --server-capability-key-fingerprint must fail closed.
    harness.advance_totp_window();
    let bad_fp_code = harness.generate_totp_code(&alice.totp_secret);
    let mut bad_fp_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &bad_fp_code]);
    let bad_fp_err = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--server-capability-key-fingerprint",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut bad_fp_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_fp_err, CliError::CapabilityDenied(_)));

    // Simulate server key substitution by mutating the locally pinned fingerprint -> open must fail closed!
    let mut pins_json: Value = serde_json::from_slice(&fs::read(&pins_path).unwrap()).unwrap();
    let server_pin = pins_json["pins"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    server_pin["fingerprint_sha256"] =
        json!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    fs::write(&pins_path, serde_json::to_vec_pretty(&pins_json).unwrap()).unwrap();

    harness.advance_totp_window();
    let sub_code = harness.generate_totp_code(&alice.totp_secret);
    let mut sub_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &sub_code]);
    let sub_err = harness
        .run_cli(
            &alice.config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut sub_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(sub_err, CliError::CapabilityDenied(ref msg) if msg.contains("changed unexpectedly")),
        "expected TOFU substitution rejection, got: {sub_err:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 6: Multi-Device Deferred Workspace Sync Preserves All Active Devices
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_device_deferred_workspace_create_syncs_all_active_devices() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;

    let alice = harness
        .provision_cli_user(
            "alice_mdev",
            "alice_mdev@veil.test",
            "AliceMdevPassword!2026",
            "dev_alice_laptop",
            "AliceLaptopPassphrase!2026",
        )
        .await;

    // Enroll a second active device for Alice in its own config_dir (independent device-bound session).
    let second_config_dir = harness.work_dir.path().join("cfg_alice_desktop");
    fs::create_dir_all(&second_config_dir).unwrap();
    let second_passphrase = "AliceDesktopPassphrase!2026";
    harness.advance_totp_window();
    let dev2_login_code = harness.generate_totp_code(&alice.totp_secret);
    let mut dev2_login_in =
        ScriptedSecretInput::from_stdin_lines(["AliceMdevPassword!2026", &dev2_login_code]);
    harness
        .run_cli(
            &second_config_dir,
            &[
                "--json",
                "login",
                "--email",
                "alice_mdev@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut dev2_login_in,
        )
        .await
        .unwrap();

    harness.advance_totp_window();
    let dev2_code = harness.generate_totp_code(&alice.totp_secret);
    let mut dev2_in = ScriptedSecretInput::from_stdin_lines([second_passphrase, &dev2_code]);
    harness
        .run_cli(
            &second_config_dir,
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_alice_desktop",
                "--label",
                "desktop",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut dev2_in,
        )
        .await
        .unwrap();

    // Create workspace prior to role assignment -> defers sync for BOTH active devices.
    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut create_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let create_json = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "MultiDevice_WS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = create_json["workspace_id"].as_str().unwrap().to_owned();
    assert_eq!(create_json["wrapped_devices"], 2);
    assert_eq!(create_json["server_synced"], false);

    // Admin assigns Owner; Alice mounts to publish the full deferred multi-device WKEK batch.
    harness
        .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;
    harness.advance_totp_window();
    let mount_code = harness.generate_totp_code(&alice.totp_secret);
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([mount_code, alice.passphrase.clone()]);
    let mount_json = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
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
        .unwrap()
        .json();
    assert_eq!(mount_json["pending_envelope_synced"], true);

    // BOTH devices (`dev_alice_laptop` and `dev_alice_desktop`) must independently decrypt the manifest!
    for (cfg_dir, dev_id, passphrase) in [
        (
            &alice.config_dir,
            "dev_alice_laptop",
            alice.passphrase.as_str(),
        ),
        (&second_config_dir, "dev_alice_desktop", second_passphrase),
    ] {
        harness.advance_totp_window();
        let list_code = harness.generate_totp_code(&alice.totp_secret);
        let mut list_in = ScriptedSecretInput::from_stdin_lines([passphrase, &list_code]);
        let list_json = harness
            .run_cli(
                cfg_dir,
                &[
                    "--json",
                    "list",
                    "--workspace-id",
                    &ws_id,
                    "--device-id",
                    dev_id,
                    "--passphrase-stdin",
                    "--totp-stdin",
                ],
                &mut list_in,
            )
            .await
            .unwrap()
            .json();
        assert_eq!(list_json["display_name"], "MultiDevice_WS");
    }
}

#[tokio::test]
async fn abac_edit_denied_editor_falls_back_to_view_only_and_blocks_export() {
    let harness = E2eHarness::spawn().await;
    let mut admin = harness.bootstrap_admin().await;
    let alice = harness
        .provision_cli_user(
            "alice_abac_edit",
            "alice_abac_edit@veil.test",
            "AliceAbacEdit!2026",
            "dev_alice_abac_edit",
            "AlicePass!2026",
        )
        .await;
    let editor = harness
        .provision_cli_user(
            "editor_abac_edit",
            "editor_abac_edit@veil.test",
            "EditorAbacEdit!2026",
            "dev_editor_abac_edit",
            "EditorPass!2026",
        )
        .await;

    // Alice creates workspace, gets Owner role, mounts, encrypts a document, and shares with Editor.
    harness.advance_totp_window();
    let ws_code = harness.generate_totp_code(&alice.totp_secret);
    let mut create_in = ScriptedSecretInput::from_stdin_lines([ws_code, alice.passphrase.clone()]);
    let ws_json = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "create",
                "--name",
                "AbacEditDeniedWS",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_in,
        )
        .await
        .unwrap()
        .json();
    let ws_id = ws_json["workspace_id"].as_str().unwrap().to_owned();

    harness
        .admin_assign_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;
    harness
        .admin_assign_role(&mut admin, &ws_id, &editor.user_id, "editor")
        .await;

    harness.advance_totp_window();
    let m_code = harness.generate_totp_code(&alice.totp_secret);
    let mut m_in = ScriptedSecretInput::from_stdin_lines([m_code, alice.passphrase.clone()]);
    harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut m_in,
        )
        .await
        .unwrap();

    // Add editor as workspace member so they hold a WKEK envelope for manifest listing too.
    harness.advance_totp_window();
    let add_code = harness.generate_totp_code(&alice.totp_secret);
    let mut add_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &add_code]);
    harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "workspace",
                "add-member",
                "--workspace-id",
                &ws_id,
                "--user-id",
                &editor.user_id,
                "--role",
                "editor",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut add_in,
        )
        .await
        .unwrap();

    let src_path = harness.work_dir.path().join("restricted_edit.txt");
    fs::write(&src_path, b"CONFIDENTIAL EDITOR VIEW ONLY PAYLOAD").unwrap();
    harness.advance_totp_window();
    let enc_code = harness.generate_totp_code(&alice.totp_secret);
    let mut enc_in = ScriptedSecretInput::from_stdin_lines([&alice.passphrase, &enc_code]);
    let enc_json = harness
        .run_cli(
            &alice.config_dir,
            &[
                "--json",
                "encrypt",
                "--workspace-id",
                &ws_id,
                "--input",
                src_path.to_str().unwrap(),
                "--virtual-path",
                "/restricted_edit.txt",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut enc_in,
        )
        .await
        .unwrap()
        .json();
    let res_id = enc_json["resource_id"].as_str().unwrap().to_owned();

    // Editor mounts the workspace.
    harness.advance_totp_window();
    let em_code = harness.generate_totp_code(&editor.totp_secret);
    let mut em_in = ScriptedSecretInput::from_stdin_lines([em_code]);
    harness
        .run_cli(
            &editor.config_dir,
            &[
                "--json",
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
            ],
            &mut em_in,
        )
        .await
        .unwrap();

    // Admin installs ABAC Deny(ActionIn([KeyUnwrapEdit])) on the workspace.
    harness.refresh_admin_step_up(&mut admin).await;
    let deny_resp = harness
        .http
        .post(harness.url(&format!("/v1/policies/{ws_id}/rules")))
        .bearer_auth(&admin.access_token)
        .header(STEP_UP_HEADER, &admin.step_up_token)
        .json(&json!({
            "effect": "deny",
            "priority": 100,
            "condition": { "type": "action_in", "actions": ["key_unwrap_edit"] },
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_resp.status(), StatusCode::CREATED);

    // 1. `veil list` falls back cleanly to view_only for the ABAC edit-denied Editor!
    harness.advance_totp_window();
    let list_code = harness.generate_totp_code(&editor.totp_secret);
    let mut list_in = ScriptedSecretInput::from_stdin_lines([&editor.passphrase, &list_code]);
    let list_json = harness
        .run_cli(
            &editor.config_dir,
            &[
                "--json",
                "list",
                "--workspace-id",
                &ws_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut list_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(list_json["access_mode"], "view_only");

    // 2. `veil open --inspect-only` falls back cleanly to view_only!
    harness.advance_totp_window();
    let open_code = harness.generate_totp_code(&editor.totp_secret);
    let mut open_in = ScriptedSecretInput::from_stdin_lines([&editor.passphrase, &open_code]);
    let open_json = harness
        .run_cli(
            &editor.config_dir,
            &[
                "--json",
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--inspect-only",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut open_in,
        )
        .await
        .unwrap()
        .json();
    assert_eq!(open_json["access_mode"], "view_only");

    // 3. `veil open --output <path>` MUST fail closed with CliError::CapabilityDenied and
    //    NEVER write the export file!
    let export_path = harness.work_dir.path().join("editor_denied_export.txt");
    harness.advance_totp_window();
    let exp_code = harness.generate_totp_code(&editor.totp_secret);
    let mut exp_in = ScriptedSecretInput::from_stdin_lines([&editor.passphrase, &exp_code]);
    let export_err = harness
        .run_cli(
            &editor.config_dir,
            &[
                "open",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--output",
                export_path.to_str().unwrap(),
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut exp_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(export_err, CliError::CapabilityDenied(_)),
        "expected CliError::CapabilityDenied, got {export_err:?}"
    );
    assert!(!export_path.exists());
}
