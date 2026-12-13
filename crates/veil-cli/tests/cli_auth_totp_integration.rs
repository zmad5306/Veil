//! End-to-end integration tests for Veil CLI authentication, RFC 6238 TOTP MFA,
//! client X25519 device enrollment, encrypted local keystore, and session hygiene
//! (Phase 1 Story #11).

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
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{TimeZone as _, Utc};
use clap::Parser as _;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt as _};
use veil_cli::{
    Cli, CliError, EncryptedDeviceKeystore, ScriptedSecretInput, SecretText, SessionStore,
    run_cli_with_io,
};
use veil_core::DeviceId;
use veil_crypto::{
    KdfParams, MemoryLockPolicy, PayloadKey, PurgeRegistry, decrypt_bytes, derive_master_key,
};
use veil_server::{
    AppState, Argon2Config, Clock as _, InMemoryAuditStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _, SecretBytes32, ServerConfig,
    TestClock, build_router,
};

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
// In-Process Axum veil-server Harness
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
                "expected valid JSON stdout, got error {err}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

struct TestHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    config_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl TestHarness {
    async fn spawn() -> Self {
        let _ = captured_log_buffer();

        let initial_time = Utc.timestamp_opt(1_700_000_010, 0).single().unwrap();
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
        config.access_token_ttl_secs = 180;
        config.refresh_token_ttl_secs = 600;
        config.step_up_ttl_secs = 90;
        config.totp_max_attempts = 5;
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
            config_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    fn config_path(&self) -> PathBuf {
        self.config_dir.path().join("veil-config")
    }

    fn session_store(&self) -> SessionStore {
        SessionStore::new(self.config_path())
    }

    async fn run_in_dir(
        &self,
        config_dir: &std::path::Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let mut full_args = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
        ];
        full_args.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::try_parse_from(full_args).unwrap();
        let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();

        run_cli_with_io(cli, fast_kdf, input, &mut stdout_buf, &mut stderr_buf).await?;
        Ok(CmdOutput {
            stdout: String::from_utf8(stdout_buf).unwrap(),
            stderr: String::from_utf8(stderr_buf).unwrap(),
        })
    }

    async fn run(
        &self,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Result<CmdOutput, CliError> {
        let dir = self.config_path();
        self.run_in_dir(&dir, subargs, input).await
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
            "test".to_owned(),
        )
        .unwrap();
        let unix_secs = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(unix_secs)
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_secrets_present(context: &str, text: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !secret.is_empty(),
            "test bug: empty secret passed to leakage check"
        );
        assert!(
            !text.contains(secret),
            "SECRET LEAKAGE in {context}: found forbidden secret material"
        );
    }
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_register_login_totp_device_enroll_whoami_and_zero_leakage() {
    let harness = TestHarness::spawn().await;
    let password = "VeilUltraSecretAccountPass!2026";
    let keystore_passphrase = "LocalDeviceKeystorePassphrase!999";

    let mut non_enroll_stdout = String::new();
    let mut all_stderr = String::new();

    // 1. Register account via --password-stdin.
    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    let reg_out = harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "Alice@Veil.Test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();
    let reg_json = reg_out.json();
    let user_id = reg_json["user_id"].as_str().unwrap().to_owned();
    assert_eq!(reg_json["username"], "alice@veil.test");
    assert_eq!(reg_json["status"], "active");
    non_enroll_stdout.push_str(&reg_out.stdout);
    all_stderr.push_str(&reg_out.stderr);

    // 2. Login before TOTP enrollment succeeds with password only.
    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    let login_out = harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "alice@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();
    let login_json = login_out.json();
    assert_eq!(login_json["user_id"], user_id);
    assert_eq!(login_json["totp_enrolled"], false);
    assert_eq!(login_json["totp_verified"], false);
    non_enroll_stdout.push_str(&login_out.stdout);
    all_stderr.push_str(&login_out.stderr);

    // Verify owner-only Unix permissions on config dir (0o700) and session.json (0o600).
    let store = harness.session_store();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::metadata(store.config_dir())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(store.session_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let initial_session = store.load_required().unwrap();
    let access_token = initial_session.access_token.expose_secret().to_owned();
    let refresh_token = initial_session.refresh_token.expose_secret().to_owned();

    // 3. Initiate TOTP enrollment (requires fresh primary-factor password).
    let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let enroll_out = harness
        .run(
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut enroll_in,
        )
        .await
        .unwrap();
    assert!(!enroll_out.stdout.contains(password));
    assert!(!enroll_out.stderr.contains(password));
    let enroll_json = enroll_out.json();
    let otpauth_uri = enroll_json["otpauth_uri"].as_str().unwrap().to_owned();
    let secret_base32 = enroll_json["secret_base32"].as_str().unwrap().to_owned();
    assert!(otpauth_uri.starts_with("otpauth://totp/"));
    assert!(otpauth_uri.contains(&secret_base32));
    all_stderr.push_str(&enroll_out.stderr);

    // 4. Confirm TOTP enrollment with real RFC 6238 code at t0.
    let code_t0 = harness.generate_totp_code(&secret_base32);
    let confirm_out = harness
        .run(
            &["--json", "totp", "confirm", "--code", &code_t0],
            &mut empty_in,
        )
        .await
        .unwrap();
    let confirm_json = confirm_out.json();
    assert_eq!(confirm_json["totp_confirmed"], true);
    non_enroll_stdout.push_str(&confirm_out.stdout);
    all_stderr.push_str(&confirm_out.stderr);

    let confirmed_session = store.load_required().unwrap();
    assert!(confirmed_session.totp_enrolled);
    let step_up_1 = confirmed_session
        .step_up_token
        .as_ref()
        .unwrap()
        .expose_secret()
        .to_owned();

    // 5. Advance TestClock by 30s to next RFC 6238 step and refresh step-up via `totp verify`.
    harness.clock.advance_secs(30);
    let code_t1 = harness.generate_totp_code(&secret_base32);
    let mut verify_in = ScriptedSecretInput::from_stdin_lines([code_t1.as_str()]);
    let verify_out = harness
        .run(
            &["--json", "totp", "verify", "--code-stdin"],
            &mut verify_in,
        )
        .await
        .unwrap();
    let verify_json = verify_out.json();
    assert_eq!(verify_json["totp_confirmed"], true);
    non_enroll_stdout.push_str(&verify_out.stdout);
    all_stderr.push_str(&verify_out.stderr);

    let verified_session = store.load_required().unwrap();
    let step_up_2 = verified_session
        .step_up_token
        .as_ref()
        .unwrap()
        .expose_secret()
        .to_owned();
    assert_ne!(step_up_1, step_up_2);

    // 6. Enroll client X25519 device using fresh step-up assertion + passphrase-protected keystore.
    let mut dev_in = ScriptedSecretInput::from_stdin_lines([keystore_passphrase]);
    let dev_out = harness
        .run(
            &[
                "--json",
                "device",
                "enroll",
                "--device-id",
                "dev_laptop_01",
                "--label",
                "Work Laptop",
                "--passphrase-stdin",
            ],
            &mut dev_in,
        )
        .await
        .unwrap();
    let dev_json = dev_out.json();
    assert_eq!(dev_json["device_id"], "dev_laptop_01");
    assert_eq!(dev_json["user_id"], user_id);
    assert_eq!(dev_json["algorithm"], "x25519-mlkem768");
    assert_eq!(dev_json["trust_posture"], "trusted");
    assert_eq!(dev_json["status"], "active");
    let reported_pubkey_b64 = dev_json["public_key_b64"].as_str().unwrap().to_owned();
    let reported_mlkem_b64 = dev_json["public_key_mlkem768_b64"]
        .as_str()
        .expect("default hybrid enrollment must report public_key_mlkem768_b64")
        .to_owned();
    let keystore_path = PathBuf::from(dev_json["keystore_path"].as_str().unwrap());
    non_enroll_stdout.push_str(&dev_out.stdout);
    all_stderr.push_str(&dev_out.stderr);

    // Verify server received ONLY the exact 32-byte X25519 + 1,184-byte ML-KEM-768 public keys.
    let server_device = harness
        .key_vault
        .find_device_key(&DeviceId::new("dev_laptop_01").unwrap())
        .await
        .unwrap()
        .expect("device key must be persisted in server key vault");
    assert_eq!(server_device.public_key_b64(), reported_pubkey_b64);
    assert_eq!(
        server_device.public_key_mlkem768_b64().as_deref(),
        Some(reported_mlkem_b64.as_str())
    );

    // Verify local encrypted keystore file has 0o600 permissions, unlocks cleanly with the
    // passphrase to the exact HybridClientKeyPair, rejects wrong passphrases, and contains ZERO
    // raw private key or ML-KEM seed bytes on disk.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ks_mode = fs::metadata(&keystore_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(ks_mode, 0o600);
    }

    let raw_keystore_disk_bytes = fs::read(&keystore_path).unwrap();
    let loaded_keystore = EncryptedDeviceKeystore::load(&keystore_path).unwrap();
    assert_eq!(loaded_keystore.format_version, 3);
    assert_eq!(loaded_keystore.algorithm, "x25519-mlkem768");
    assert!(loaded_keystore.has_signing_key());
    let registry = PurgeRegistry::new();
    let unlocked_pair = loaded_keystore
        .unlock(&SecretText::new(keystore_passphrase), &registry)
        .unwrap();
    assert!(unlocked_pair.is_hybrid());
    assert!(unlocked_pair.has_signing_key());
    assert_eq!(
        unlocked_pair.x25519_public_key().as_bytes(),
        &server_device.public_key_x25519
    );
    assert_eq!(
        Some(unlocked_pair.ed25519_verifying_key().unwrap().as_bytes()),
        server_device.public_key_ed25519.as_ref()
    );
    assert_eq!(
        unlocked_pair
            .hybrid_public_key()
            .unwrap()
            .ml_kem_768
            .as_bytes()
            .as_slice(),
        server_device.public_key_mlkem768.as_deref().unwrap()
    );

    // Decrypt the raw 96-byte private secret (32B X25519 scalar || 64B ML-KEM-768 seed) solely
    // for test assertions to prove zero raw private key bytes exist on disk or on the server.
    let salt = BASE64_STANDARD
        .decode(&loaded_keystore.kdf.salt_b64)
        .unwrap();
    let kdf_params = KdfParams::new(
        loaded_keystore.kdf.memory_cost_kib,
        loaded_keystore.kdf.time_cost,
        loaded_keystore.kdf.parallelism,
    )
    .unwrap();
    let wrapping_key = PayloadKey::from_secret_buffer(
        derive_master_key(
            keystore_passphrase.as_bytes(),
            &salt,
            &kdf_params,
            MemoryLockPolicy::BestEffort,
        )
        .unwrap(),
    )
    .unwrap();
    let aad = format!(
        "veil-cli:device-keystore:v3:{}:{}:{}:{}:{}:{}:{}",
        loaded_keystore.user_id,
        loaded_keystore.device_id,
        loaded_keystore.algorithm,
        loaded_keystore.public_key_b64,
        loaded_keystore.public_key_mlkem768_b64.as_deref().unwrap(),
        loaded_keystore.signing_algorithm.as_deref().unwrap(),
        loaded_keystore.public_key_signing_b64.as_deref().unwrap(),
    );
    let ct = BASE64_STANDARD
        .decode(&loaded_keystore.encrypted_private_key_b64)
        .unwrap();
    let raw_private_material = decrypt_bytes(&wrapping_key, aad.as_bytes(), &ct).unwrap();
    let raw_material_slice = raw_private_material.try_as_slice().unwrap();
    assert_eq!(raw_material_slice.len(), 128);
    let raw_scalar_slice = &raw_material_slice[..32];
    let raw_mlkem_seed_slice = &raw_material_slice[32..96];
    let raw_ed25519_seed_slice = &raw_material_slice[96..128];
    let raw_scalar_b64 = BASE64_STANDARD.encode(raw_scalar_slice);
    let raw_scalar_hex = hex::encode(raw_scalar_slice);
    let raw_seed_b64 = BASE64_STANDARD.encode(raw_mlkem_seed_slice);
    let raw_seed_hex = hex::encode(raw_mlkem_seed_slice);
    let raw_ed25519_b64 = BASE64_STANDARD.encode(raw_ed25519_seed_slice);
    let raw_ed25519_hex = hex::encode(raw_ed25519_seed_slice);
    assert!(
        !raw_keystore_disk_bytes
            .windows(raw_ed25519_seed_slice.len())
            .any(|w| w == raw_ed25519_seed_slice),
        "raw Ed25519 DPoP seed bytes must NEVER appear on disk"
    );
    assert!(
        !String::from_utf8_lossy(&raw_keystore_disk_bytes).contains(&raw_ed25519_b64)
            && !String::from_utf8_lossy(&raw_keystore_disk_bytes).contains(&raw_ed25519_hex),
        "encoded Ed25519 DPoP seed must NEVER appear on disk"
    );

    assert_ne!(
        server_device.public_key_x25519.as_slice(),
        raw_scalar_slice,
        "server must receive only public key, never private key scalar"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_scalar_slice),
        "encrypted keystore on disk must contain zero raw X25519 scalar bytes"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_mlkem_seed_slice),
        "encrypted keystore on disk must contain zero raw ML-KEM-768 seed bytes"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_scalar_b64.as_bytes()),
        "encrypted keystore on disk must not contain base64 private key scalar"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_scalar_hex.as_bytes()),
        "encrypted keystore on disk must not contain hex private key scalar"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_seed_b64.as_bytes()),
        "encrypted keystore on disk must not contain base64 ML-KEM-768 seed"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, raw_seed_hex.as_bytes()),
        "encrypted keystore on disk must not contain hex ML-KEM-768 seed"
    );
    assert!(
        !contains_subsequence(&raw_keystore_disk_bytes, keystore_passphrase.as_bytes()),
        "encrypted keystore on disk must not contain user passphrase"
    );

    // 7. `whoami` reports account & device status without leaking tokens.
    let whoami_out = harness
        .run(&["--json", "whoami"], &mut empty_in)
        .await
        .unwrap();
    let whoami_json = whoami_out.json();
    assert_eq!(whoami_json["user_id"], user_id);
    assert_eq!(whoami_json["username"], "alice@veil.test");
    assert_eq!(whoami_json["totp_enrolled"], true);
    assert_eq!(whoami_json["step_up_cached"], true);
    assert_eq!(whoami_json["active_device_id"], "dev_laptop_01");
    assert_eq!(whoami_json["devices"].as_array().unwrap().len(), 1);
    non_enroll_stdout.push_str(&whoami_out.stdout);
    all_stderr.push_str(&whoami_out.stderr);

    // 8. `device list` returns the enrolled device cleanly.
    let list_out = harness
        .run(&["--json", "device", "list"], &mut empty_in)
        .await
        .unwrap();
    let list_json = list_out.json();
    assert_eq!(list_json["active_device_id"], "dev_laptop_01");
    assert_eq!(list_json["devices"][0]["device_id"], "dev_laptop_01");
    non_enroll_stdout.push_str(&list_out.stdout);
    all_stderr.push_str(&list_out.stderr);

    // 9. Zero-leakage audit across stdout, stderr, and tracing logs.
    let logs = log_snapshot();
    let all_sensitive = [
        password,
        keystore_passphrase,
        access_token.as_str(),
        refresh_token.as_str(),
        step_up_1.as_str(),
        step_up_2.as_str(),
        code_t0.as_str(),
        code_t1.as_str(),
        raw_scalar_b64.as_str(),
        raw_scalar_hex.as_str(),
    ];
    assert_no_secrets_present("stdout", &non_enroll_stdout, &all_sensitive);
    assert_no_secrets_present("stderr", &all_stderr, &all_sensitive);
    assert_no_secrets_present("tracing logs", &logs, &all_sensitive);
    assert_no_secrets_present(
        "stderr (totp enroll)",
        &all_stderr,
        &[otpauth_uri.as_str(), secret_base32.as_str()],
    );
    assert_no_secrets_present(
        "tracing logs (totp enroll)",
        &logs,
        &[otpauth_uri.as_str(), secret_base32.as_str()],
    );
}

#[tokio::test]
async fn rejects_missing_wrong_and_replayed_totp_during_login_step_up_and_device_enrollment() {
    let harness = TestHarness::spawn().await;
    let password = "StrongMfaTestPassword!2026";
    let passphrase = "DeviceKeyPassphrase!2026";

    // Register, login, enroll & confirm TOTP at t0.
    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "bob@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "bob@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let enroll_out = harness
        .run(
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut enroll_in,
        )
        .await
        .unwrap();
    let secret_base32 = enroll_out.json()["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();

    let code_t0 = harness.generate_totp_code(&secret_base32);
    harness
        .run(
            &["--json", "totp", "confirm", "--code", &code_t0],
            &mut empty_in,
        )
        .await
        .unwrap();

    // --- 1. Step-up (`totp verify`) rejections ---
    // Missing TOTP code (non-interactive, no --code / --code-stdin).
    let missing_err = harness
        .run(&["totp", "verify"], &mut empty_in)
        .await
        .unwrap_err();
    assert!(matches!(missing_err, CliError::TotpCodeRequired(_)));

    // Wrong TOTP code.
    let wrong_code = if code_t0 == "000000" {
        "999999"
    } else {
        "000000"
    };
    let wrong_err = harness
        .run(&["totp", "verify", "--code", wrong_code], &mut empty_in)
        .await
        .unwrap_err();
    assert_eq!(wrong_err.server_code(), Some("TOTP_INVALID_CODE"));

    // Replayed TOTP code (same time-step t0 already consumed during confirm).
    let replay_err = harness
        .run(&["totp", "verify", "--code", &code_t0], &mut empty_in)
        .await
        .unwrap_err();
    assert_eq!(replay_err.server_code(), Some("TOTP_REPLAY_DETECTED"));

    // --- 2. Device enrollment rejections ---
    // Expire the cached step-up assertion (TTL = 90s) and attempt device enroll without refreshing.
    harness.clock.advance_secs(100);
    let mut expired_dev_in = ScriptedSecretInput::from_stdin_lines([passphrase]);
    let exp_err = harness
        .run(
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_expired",
                "--passphrase-stdin",
            ],
            &mut expired_dev_in,
        )
        .await
        .unwrap_err();
    assert_eq!(exp_err.server_code(), Some("TOTP_STEP_UP_EXPIRED"));
    assert!(
        !harness
            .session_store()
            .device_keystore_path(&DeviceId::new("dev_expired").unwrap())
            .exists(),
        "failed device enrollment must not persist local keystore"
    );

    // Strip cached step-up token to test missing step-up header enforcement.
    let mut sess = harness.session_store().load_required().unwrap();
    sess.step_up_token = None;
    harness.session_store().save(&sess).unwrap();

    let mut missing_stepup_in = ScriptedSecretInput::from_stdin_lines([passphrase]);
    let missing_su_err = harness
        .run(
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_no_stepup",
                "--passphrase-stdin",
            ],
            &mut missing_stepup_in,
        )
        .await
        .unwrap_err();
    assert_eq!(missing_su_err.server_code(), Some("TOTP_STEP_UP_REQUIRED"));
    assert!(
        !harness
            .session_store()
            .device_keystore_path(&DeviceId::new("dev_no_stepup").unwrap())
            .exists()
    );

    // Wrong TOTP code supplied via --totp-stdin during device enrollment.
    let mut wrong_dev_in = ScriptedSecretInput::from_stdin_lines([passphrase, wrong_code]);
    let wrong_dev_err = harness
        .run(
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_wrong_code",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut wrong_dev_in,
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_dev_err.server_code(), Some("TOTP_INVALID_CODE"));
    assert!(
        !harness
            .session_store()
            .device_keystore_path(&DeviceId::new("dev_wrong_code").unwrap())
            .exists()
    );

    // Consume a valid TOTP code at current step, then replay it during device enrollment.
    let code_t1 = harness.generate_totp_code(&secret_base32);
    let mut verify_in = ScriptedSecretInput::from_stdin_lines([code_t1.as_str()]);
    harness
        .run(&["totp", "verify", "--code-stdin"], &mut verify_in)
        .await
        .unwrap();

    let mut replay_dev_in = ScriptedSecretInput::from_stdin_lines([passphrase, code_t1.as_str()]);
    let replay_dev_err = harness
        .run(
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_replayed",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut replay_dev_in,
        )
        .await
        .unwrap_err();
    assert_eq!(replay_dev_err.server_code(), Some("TOTP_REPLAY_DETECTED"));
    assert!(
        !harness
            .session_store()
            .device_keystore_path(&DeviceId::new("dev_replayed").unwrap())
            .exists()
    );
    assert!(
        harness
            .key_vault
            .find_device_key(&DeviceId::new("dev_replayed").unwrap())
            .await
            .unwrap()
            .is_none()
    );

    // --- 3. Login rejections once TOTP MFA is enrolled ---
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_cfg = fresh_dir.path().join("cfg");

    // Missing TOTP code (non-interactive without --totp-stdin).
    let mut login_missing_totp = ScriptedSecretInput::from_stdin_lines([password]);
    let login_missing_err = harness
        .run_in_dir(
            &fresh_cfg,
            &["login", "--email", "bob@veil.test", "--password-stdin"],
            &mut login_missing_totp,
        )
        .await
        .unwrap_err();
    assert!(matches!(login_missing_err, CliError::TotpCodeRequired(_)));
    assert!(
        !SessionStore::new(fresh_cfg.clone()).session_path().exists(),
        "failed TOTP login must not persist any local session"
    );

    // Wrong TOTP code during login.
    let mut login_wrong_totp = ScriptedSecretInput::from_stdin_lines([password, wrong_code]);
    let login_wrong_err = harness
        .run_in_dir(
            &fresh_cfg,
            &[
                "login",
                "--email",
                "bob@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_wrong_totp,
        )
        .await
        .unwrap_err();
    assert_eq!(login_wrong_err.server_code(), Some("TOTP_INVALID_CODE"));
    assert!(!SessionStore::new(fresh_cfg.clone()).session_path().exists());

    // Replayed TOTP code during login (`code_t1` already consumed).
    let mut login_replay_totp = ScriptedSecretInput::from_stdin_lines([password, code_t1.as_str()]);
    let login_replay_err = harness
        .run_in_dir(
            &fresh_cfg,
            &[
                "login",
                "--email",
                "bob@veil.test",
                "--password-stdin",
                "--totp-stdin",
            ],
            &mut login_replay_totp,
        )
        .await
        .unwrap_err();
    assert_eq!(login_replay_err.server_code(), Some("TOTP_REPLAY_DETECTED"));
    assert!(!SessionStore::new(fresh_cfg.clone()).session_path().exists());

    // Advance clock 30s and authenticate with a fresh valid RFC 6238 code via interactive prompt!
    harness.clock.advance_secs(30);
    let code_t2 = harness.generate_totp_code(&secret_base32);
    let mut interactive_login =
        ScriptedSecretInput::from_interactive_lines([password, code_t2.as_str()]);
    let ok_login = harness
        .run_in_dir(
            &fresh_cfg,
            &["--json", "login", "--email", "bob@veil.test"],
            &mut interactive_login,
        )
        .await
        .unwrap();
    let ok_json = ok_login.json();
    assert_eq!(ok_json["totp_enrolled"], true);
    assert_eq!(ok_json["totp_verified"], true);
    assert!(SessionStore::new(fresh_cfg).session_path().exists());
}

#[tokio::test]
async fn logout_revokes_server_session_and_clears_local_state() {
    let harness = TestHarness::spawn().await;
    let password = "LogoutFlowStrongPassword!2026";

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "carol@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "carol@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    // Verify authenticated command succeeds prior to logout.
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let whoami_before = harness
        .run(&["--json", "whoami"], &mut empty_in)
        .await
        .unwrap();
    assert_eq!(whoami_before.json()["username"], "carol@veil.test");

    // Snapshot raw session file bytes to verify server-side revocation even if replayed.
    let session_path = harness.session_store().session_path();
    let stolen_session_bytes = fs::read(&session_path).unwrap();

    // Run `veil logout`.
    let logout_out = harness
        .run(&["--json", "logout"], &mut empty_in)
        .await
        .unwrap();
    let logout_json = logout_out.json();
    assert_eq!(logout_json["session_revoked"], true);
    assert_eq!(logout_json["local_session_cleared"], true);
    assert!(
        !session_path.exists(),
        "local session token file must be removed after logout"
    );

    // Subsequent authenticated commands fail immediately due to cleared local session.
    let whoami_err = harness.run(&["whoami"], &mut empty_in).await.unwrap_err();
    assert!(matches!(whoami_err, CliError::NotAuthenticated(_)));

    let totp_err = harness
        .run(&["totp", "enroll"], &mut empty_in)
        .await
        .unwrap_err();
    assert!(matches!(totp_err, CliError::NotAuthenticated(_)));

    // Even if an attacker restores the pre-logout session file, the server rejects it as revoked.
    fs::write(&session_path, &stolen_session_bytes).unwrap();
    let revoked_err = harness.run(&["whoami"], &mut empty_in).await.unwrap_err();
    assert_eq!(revoked_err.server_code(), Some("SESSION_REVOKED"));
}

async fn exec_bin(
    bin: &str,
    server_url: &str,
    config_dir: &std::path::Path,
    args: &[&str],
    stdin_payload: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = TokioCommand::new(bin);
    cmd.arg("--server-url")
        .arg(server_url)
        .arg("--config-dir")
        .arg(config_dir)
        .arg("--json")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    if let Some(payload) = stdin_payload {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(payload.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    } else {
        drop(child.stdin.take());
    }

    let output = child.wait_with_output().await.unwrap();
    (
        output.status.success(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[tokio::test]
async fn binary_subprocess_end_to_end_via_stdin_pipes() {
    let harness = TestHarness::spawn().await;
    let bin = env!("CARGO_BIN_EXE_veil-cli");
    let config_dir = harness.config_path();
    let password = "SubprocessPipePassword!2026";
    let passphrase = "SubprocessKeystorePass!2026";

    // Register
    let (ok, out, err) = exec_bin(
        bin,
        &harness.server_url,
        &config_dir,
        &["register", "--email", "dave@veil.test", "--password-stdin"],
        Some(&format!("{password}\n")),
    )
    .await;
    assert!(ok, "register failed: {err}");
    assert!(!out.contains(password) && !err.contains(password));

    // Login (pre-TOTP)
    let (ok, out, err) = exec_bin(
        bin,
        &harness.server_url,
        &config_dir,
        &["login", "--email", "dave@veil.test", "--password-stdin"],
        Some(&format!("{password}\n")),
    )
    .await;
    assert!(ok, "login failed: {err}");
    assert!(!out.contains(password) && !err.contains(password));

    // TOTP enroll (requires current password via --password-stdin)
    let (ok, out, err) = exec_bin(
        bin,
        &harness.server_url,
        &config_dir,
        &["totp", "enroll", "--password-stdin"],
        Some(&format!("{password}\n")),
    )
    .await;
    assert!(ok, "totp enroll failed: {err}");
    assert!(!out.contains(password));
    assert!(!err.contains(password));
    let enroll_val: Value = serde_json::from_str(&out).unwrap();
    let secret_b32 = enroll_val["secret_base32"].as_str().unwrap();

    // TOTP confirm via --code-stdin
    let code0 = harness.generate_totp_code(secret_b32);
    let (ok, out, err) = exec_bin(
        bin,
        &harness.server_url,
        &config_dir,
        &["totp", "confirm", "--code-stdin"],
        Some(&format!("{code0}\n")),
    )
    .await;
    assert!(ok, "totp confirm failed: {err}");
    assert!(!out.contains(&code0) && !err.contains(&code0));

    // Device enroll via --passphrase-stdin
    let (ok, out, err) = exec_bin(
        bin,
        &harness.server_url,
        &config_dir,
        &[
            "device",
            "enroll",
            "--device-id",
            "dev_subproc_01",
            "--passphrase-stdin",
        ],
        Some(&format!("{passphrase}\n")),
    )
    .await;
    assert!(ok, "device enroll failed: {err}");
    assert!(!out.contains(passphrase) && !err.contains(passphrase));

    // Logout
    let (ok, out, err) = exec_bin(bin, &harness.server_url, &config_dir, &["logout"], None).await;
    assert!(ok, "logout failed: {err}");
    let logout_val: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(logout_val["session_revoked"], true);

    // Subsequent whoami must fail with non-zero exit code.
    let (ok, _out, _err) = exec_bin(bin, &harness.server_url, &config_dir, &["whoami"], None).await;
    assert!(!ok, "whoami after logout must exit non-zero");
}

#[tokio::test]
async fn human_readable_flow_and_device_revoke_leaks_zero_secrets() {
    let harness = TestHarness::spawn().await;
    let password = "HumanReadableFlowPassword!2026";
    let passphrase = "HumanReadableKeystorePass!2026";
    let mut non_enroll_stdout = String::new();

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    let reg_out = harness
        .run(
            &["register", "--email", "eve@veil.test", "--password-stdin"],
            &mut reg_in,
        )
        .await
        .unwrap();
    assert!(reg_out.stdout.contains("Registered account:"));
    non_enroll_stdout.push_str(&reg_out.stdout);

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    let login_out = harness
        .run(
            &["login", "--email", "eve@veil.test", "--password-stdin"],
            &mut login_in,
        )
        .await
        .unwrap();
    assert!(login_out.stdout.contains("Authenticated session:"));
    non_enroll_stdout.push_str(&login_out.stdout);

    let session = harness.session_store().load_required().unwrap();
    let access_token = session.access_token.expose_secret().to_owned();
    let refresh_token = session.refresh_token.expose_secret().to_owned();

    let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let enroll_out = harness
        .run(&["totp", "enroll", "--password-stdin"], &mut enroll_in)
        .await
        .unwrap();
    assert!(enroll_out.stdout.contains("otpauth_uri:"));
    let secret_base32 = enroll_out
        .stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("secret:"))
        .map(str::trim)
        .unwrap()
        .to_owned();

    let code0 = harness.generate_totp_code(&secret_base32);
    let confirm_out = harness
        .run(&["totp", "confirm", "--code", &code0], &mut empty_in)
        .await
        .unwrap();
    assert!(confirm_out.stdout.contains("TOTP enrollment confirmed"));
    non_enroll_stdout.push_str(&confirm_out.stdout);

    let step_up = harness
        .session_store()
        .load_required()
        .unwrap()
        .step_up_token
        .unwrap()
        .expose_secret()
        .to_owned();

    let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase]);
    let dev_out = harness
        .run(
            &[
                "device",
                "enroll",
                "--device-id",
                "dev_eve_01",
                "--passphrase-stdin",
            ],
            &mut dev_in,
        )
        .await
        .unwrap();
    assert!(dev_out.stdout.contains("Enrolled device:"));
    non_enroll_stdout.push_str(&dev_out.stdout);

    let whoami_out = harness.run(&["whoami"], &mut empty_in).await.unwrap();
    assert!(whoami_out.stdout.contains("dev_eve_01"));
    non_enroll_stdout.push_str(&whoami_out.stdout);

    let list_out = harness
        .run(&["device", "list"], &mut empty_in)
        .await
        .unwrap();
    assert!(list_out.stdout.contains("dev_eve_01"));
    non_enroll_stdout.push_str(&list_out.stdout);

    let mut revoke_in = ScriptedSecretInput::from_stdin_lines([passphrase]);
    let revoke_out = harness
        .run(
            &[
                "device",
                "revoke",
                "--device-id",
                "dev_eve_01",
                "--passphrase-stdin",
            ],
            &mut revoke_in,
        )
        .await
        .unwrap();
    assert!(revoke_out.stdout.contains("Revoked device `dev_eve_01`"));
    assert!(!revoke_out.stdout.contains("rotate-wkek"));
    non_enroll_stdout.push_str(&revoke_out.stdout);

    let status_out = harness.run(&["status"], &mut empty_in).await.unwrap();
    assert!(status_out.stdout.contains("aes-256-gcm"));
    non_enroll_stdout.push_str(&status_out.stdout);

    // Revoking the device bound to the active session cascade-revokes that server session
    // (ADR-005 §3.4.2), so subsequent `veil logout` cleanly clears the local session file.
    let logout_out = harness.run(&["logout"], &mut empty_in).await.unwrap();
    assert!(
        logout_out.stdout.contains("Logged out")
            || logout_out
                .stdout
                .contains("Signed out locally (local session cleared)"),
        "unexpected logout output after device revocation: {}",
        logout_out.stdout
    );
    non_enroll_stdout.push_str(&logout_out.stdout);

    assert_no_secrets_present(
        "human-readable stdout",
        &non_enroll_stdout,
        &[
            password,
            passphrase,
            &access_token,
            &refresh_token,
            &step_up,
            &code0,
            &secret_base32,
        ],
    );
}

#[tokio::test]
async fn cross_server_session_mismatch_fails_closed_without_transmitting_tokens() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let harness = TestHarness::spawn().await;
    let password = "CrossServerIsolationPass!2026";

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "frank@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "frank@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    // Spin up a second loopback server that counts every received request.
    let rogue_hits = Arc::new(AtomicUsize::new(0));
    let rogue_counter = Arc::clone(&rogue_hits);
    let rogue_router = axum::Router::new().fallback(move || {
        let counter = Arc::clone(&rogue_counter);
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::OK
        }
    });
    let rogue_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let rogue_url = format!("http://{}", rogue_listener.local_addr().unwrap());
    let _rogue_handle = tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_router).await;
    });

    // Running any authenticated command with a different --server-url must fail closed
    // before sending any HTTP request to the other server.
    let fast_kdf = KdfParams::new(1024, 1, 1).unwrap();
    for cmd_args in [
        vec!["whoami"],
        vec!["logout"],
        vec!["totp", "enroll"],
        vec!["device", "list"],
    ] {
        let mut full_args = vec![
            "veil".to_owned(),
            "--server-url".to_owned(),
            rogue_url.clone(),
            "--config-dir".to_owned(),
            harness.config_path().display().to_string(),
        ];
        full_args.extend(cmd_args.into_iter().map(str::to_owned));

        let cli = Cli::try_parse_from(full_args).unwrap();
        let mut input = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let err = run_cli_with_io(cli, fast_kdf, &mut input, &mut stdout, &mut stderr)
            .await
            .unwrap_err();
        assert!(matches!(err, CliError::NotAuthenticated(_)));
    }

    assert_eq!(
        rogue_hits.load(Ordering::SeqCst),
        0,
        "tokens must NEVER be transmitted to a mismatched server URL"
    );
}

#[tokio::test]
async fn client_refuses_http_redirects_and_never_forwards_step_up_headers() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Trap server that should never receive redirected requests.
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_counter = Arc::clone(&trap_hits);
    let trap_router = axum::Router::new().fallback(move || {
        let counter = Arc::clone(&trap_counter);
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::OK
        }
    });
    let trap_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let trap_url = format!("http://{}/stolen", trap_listener.local_addr().unwrap());
    let _trap_handle = tokio::spawn(async move {
        let _ = axum::serve(trap_listener, trap_router).await;
    });

    // Redirector returning 307 Temporary Redirect to the trap server.
    let redirect_target = trap_url.clone();
    let redirect_router = axum::Router::new().fallback(move || {
        let loc = redirect_target.clone();
        async move {
            (
                axum::http::StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, loc)],
            )
        }
    });
    let redirect_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let redirect_url = format!("http://{}", redirect_listener.local_addr().unwrap());
    let _redirect_handle = tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_router).await;
    });

    let client = veil_cli::VeilApiClient::new(&redirect_url).unwrap();
    let err = client
        .enroll_device(
            &SecretText::new("access_tok_secret"),
            Some(&SecretText::new("step_up_tok_secret")),
            &DeviceId::new("dev_redirect_test").unwrap(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            None,
        )
        .await
        .unwrap_err();

    assert!(matches!(err, CliError::Server { status: 307, .. }));
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "client must never follow HTTP redirects or forward X-Veil-Step-Up headers"
    );
}

#[tokio::test]
async fn interactive_device_enroll_and_revoke_refresh_expired_and_missing_step_up() {
    let harness = TestHarness::spawn().await;
    let password = "InteractiveStepUpPass!2026";
    let passphrase = "InteractiveKeystorePass!2026";

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "grace@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "grace@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    let mut enroll_in = ScriptedSecretInput::from_stdin_lines([password]);
    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let enroll_out = harness
        .run(
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut enroll_in,
        )
        .await
        .unwrap();
    let secret_base32 = enroll_out.json()["secret_base32"]
        .as_str()
        .unwrap()
        .to_owned();

    let code_t0 = harness.generate_totp_code(&secret_base32);
    harness
        .run(
            &["--json", "totp", "confirm", "--code", &code_t0],
            &mut empty_in,
        )
        .await
        .unwrap();

    // Advance TestClock past step_up_ttl_secs (90s) so the cached step-up token is expired.
    // Interactive `device enroll` must detect expiry, prompt for a fresh TOTP code, refresh
    // step-up, and enroll the device cleanly.
    harness.clock.advance_secs(120);
    let code_t1 = harness.generate_totp_code(&secret_base32);
    let mut interactive_enroll =
        ScriptedSecretInput::from_interactive_lines([passphrase, code_t1.as_str()]);
    let enroll_dev = harness
        .run(
            &["--json", "device", "enroll", "--device-id", "dev_grace_01"],
            &mut interactive_enroll,
        )
        .await
        .unwrap();
    assert_eq!(enroll_dev.json()["device_id"], "dev_grace_01");

    // Clear the cached step-up token and run interactive `device revoke` without --totp-stdin:
    // it must prompt interactively for a fresh TOTP code, refresh step-up, and revoke the device.
    let mut sess = harness.session_store().load_required().unwrap();
    sess.step_up_token = None;
    sess.step_up_expires_at = None;
    harness.session_store().save(&sess).unwrap();

    harness.clock.advance_secs(30);
    let code_t2 = harness.generate_totp_code(&secret_base32);
    let mut interactive_revoke =
        ScriptedSecretInput::from_interactive_lines([code_t2.as_str(), passphrase]);
    let revoke_dev = harness
        .run(
            &["--json", "device", "revoke", "--device-id", "dev_grace_01"],
            &mut interactive_revoke,
        )
        .await
        .unwrap();
    assert_eq!(revoke_dev.json()["device_id"], "dev_grace_01");
    assert_eq!(revoke_dev.json()["status"], "revoked");
}

#[tokio::test]
async fn logout_revokes_via_refresh_token_after_access_expiry_and_reports_local_only_signout() {
    let harness = TestHarness::spawn().await;
    let email = "refresh_cli_logout@veil.test";
    let password = "RefreshCliLogoutPass!2026";

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &["--json", "register", "--email", email, "--password-stdin"],
            &mut reg_in,
        )
        .await
        .unwrap();

    // 1. Login, snapshot refresh_token, expire access_token (> 180s) while refresh_token (< 600s) is valid.
    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &["--json", "login", "--email", email, "--password-stdin"],
            &mut login_in,
        )
        .await
        .unwrap();
    let sess = harness.session_store().load_required().unwrap();
    let snapshotted_refresh = sess.refresh_token.expose_secret().to_owned();

    harness.clock.advance_secs(181);

    let mut empty_in = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let out = harness
        .run(&["--json", "logout"], &mut empty_in)
        .await
        .unwrap();
    let out_json = out.json();
    assert_eq!(out_json["session_revoked"], true);
    assert_eq!(out_json["local_session_cleared"], true);
    assert!(
        !harness.session_store().session_path().exists(),
        "local session.json must be removed on logout"
    );

    // Direct refresh call against veil-server must now fail closed with 401 SESSION_REVOKED.
    let api = veil_cli::VeilApiClient::new(&harness.server_url).unwrap();
    let refresh_err = api
        .refresh(&SecretText::new(&snapshotted_refresh))
        .await
        .unwrap_err();
    assert!(
        matches!(refresh_err, CliError::Server { status: 401, ref code, .. } if code == "SESSION_REVOKED"),
        "expected 401 SESSION_REVOKED after refresh-token logout, got {refresh_err:?}"
    );

    // 2. Login again, expire BOTH access and refresh tokens (> 600s), run human logout:
    //    local session is STILL cleared, and output distinguishes local-only sign-out cleanly.
    let mut login_in2 = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &["--json", "login", "--email", email, "--password-stdin"],
            &mut login_in2,
        )
        .await
        .unwrap();
    let sess2 = harness.session_store().load_required().unwrap();
    let tok2_access = sess2.access_token.expose_secret().to_owned();
    let tok2_refresh = sess2.refresh_token.expose_secret().to_owned();

    harness.clock.advance_secs(601);

    let mut empty_in2 = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let human_out = harness.run(&["logout"], &mut empty_in2).await.unwrap();
    assert!(
        !harness.session_store().session_path().exists(),
        "local session.json must be removed even when server revocation fails"
    );
    assert!(
        human_out.stdout.contains("Signed out locally"),
        "human stdout must distinguish local-only sign-out: {}",
        human_out.stdout
    );
    assert!(
        human_out.stderr.contains("warning:"),
        "human stderr must warn about unconfirmed server revocation: {}",
        human_out.stderr
    );
    assert!(!human_out.stdout.contains(&tok2_access));
    assert!(!human_out.stdout.contains(&tok2_refresh));
    assert!(!human_out.stderr.contains(&tok2_access));
    assert!(!human_out.stderr.contains(&tok2_refresh));

    // 3. Same expired-refresh scenario in --json mode reports session_revoked: false, local_session_cleared: true.
    let mut login_in3 = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &["--json", "login", "--email", email, "--password-stdin"],
            &mut login_in3,
        )
        .await
        .unwrap();
    harness.clock.advance_secs(601);
    let mut empty_in3 = ScriptedSecretInput::from_stdin_lines(Vec::<String>::new());
    let json_out = harness
        .run(&["--json", "logout"], &mut empty_in3)
        .await
        .unwrap();
    assert_eq!(json_out.json()["session_revoked"], false);
    assert_eq!(json_out.json()["local_session_cleared"], true);
}

#[tokio::test]
async fn totp_enroll_cli_rejects_wrong_password_and_accepts_interactive_hidden_prompt() {
    let harness = TestHarness::spawn().await;
    let password = "TotpCliPrimaryAuth!2026";

    let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "register",
                "--email",
                "totp_cli_pw@veil.test",
                "--password-stdin",
            ],
            &mut reg_in,
        )
        .await
        .unwrap();

    let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
    harness
        .run(
            &[
                "--json",
                "login",
                "--email",
                "totp_cli_pw@veil.test",
                "--password-stdin",
            ],
            &mut login_in,
        )
        .await
        .unwrap();

    // 1. Wrong password via --password-stdin fails with server 401 INVALID_CREDENTIALS.
    let mut wrong_in = ScriptedSecretInput::from_stdin_lines(["WrongAccountPass!999"]);
    let wrong_err = harness
        .run(
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut wrong_in,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            wrong_err,
            CliError::Server {
                status: 401,
                ref code,
                ..
            } if code == "INVALID_CREDENTIALS"
        ),
        "expected 401 INVALID_CREDENTIALS, got {wrong_err:?}"
    );

    // 2. Empty stdin password fails closed locally with InvalidInput.
    let mut blank_in = ScriptedSecretInput::from_stdin_lines([""]);
    let blank_err = harness
        .run(
            &["--json", "totp", "enroll", "--password-stdin"],
            &mut blank_in,
        )
        .await
        .unwrap_err();
    assert!(matches!(blank_err, CliError::InvalidInput(_)));

    // 3. Interactive hidden prompt succeeds without --password-stdin.
    let mut interactive_in = ScriptedSecretInput::from_interactive_lines([password]);
    let ok_out = harness
        .run(&["--json", "totp", "enroll"], &mut interactive_in)
        .await
        .unwrap();
    assert!(ok_out.json()["secret_base32"].as_str().is_some());
    assert!(!ok_out.stdout.contains(password));
    assert!(!ok_out.stderr.contains(password));
}
